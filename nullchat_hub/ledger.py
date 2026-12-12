"""Hard budget ledger.

Before any provider call the hub reserves the worst case
(input tokens about to be sent × input price + max_tokens × output price)
in one SQLite transaction. The reservation is refused when it would put the
calendar month, across every room and provider, over the monthly cap, or the
room's America/New_York day over that room's daily cap.

The row is committed before the call returns to the caller. Two connections
cannot both pass the check: BEGIN IMMEDIATE takes the write lock, and the
second transaction sees the first reservation. An open reservation counts
its full amount until it is settled. Settlement charges the provider's
reported usage, never more than the reservation. Missing usage charges the
whole reservation.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from nullchat_hub.db import connect, ensure_schema
from nullchat_hub.money import token_cost_micros


@dataclass(frozen=True)
class ReserveResult:
    ok: bool
    reason: str | None  # "monthly" or "daily" when refused
    reservation_id: int | None
    reserved_micros: int
    month_charged_micros: int
    day_charged_micros: int


def _charged(conn, where: str, args: tuple) -> int:
    row = conn.execute(
        f"""
        SELECT COALESCE(SUM(
            CASE WHEN status='settled' THEN settled_micros ELSE reserved_micros END
        ), 0) AS charged
        FROM reservations
        WHERE status IN ('open', 'settled') AND {where}
        """,
        args,
    ).fetchone()
    return int(row["charged"])


def _split(conn, where: str, args: tuple) -> tuple[int, int]:
    row = conn.execute(
        f"""
        SELECT
          COALESCE(SUM(CASE WHEN status='settled' THEN settled_micros ELSE 0 END), 0) AS settled,
          COALESCE(SUM(CASE WHEN status='open' THEN reserved_micros ELSE 0 END), 0) AS open_hold
        FROM reservations
        WHERE status IN ('open', 'settled') AND {where}
        """,
        args,
    ).fetchone()
    return int(row["settled"]), int(row["open_hold"])


class Ledger:
    def __init__(self, path: str, monthly_cap_micros: int):
        if int(monthly_cap_micros) < 1:
            raise ValueError("monthly cap must be > 0")
        self.path = str(path)
        self.monthly_cap_micros = int(monthly_cap_micros)
        conn = connect(self.path)
        try:
            ensure_schema(conn)
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        return connect(self.path)

    def reserve(
        self,
        *,
        room_id: str,
        bot_id: str,
        model: str,
        month: str,
        day: str,
        amount: int,
        input_tokens: int,
        output_cap: int,
        in_per_million: int,
        out_per_million: int,
        room_daily_cap: int,
        now_iso: str,
    ) -> ReserveResult:
        """Commit a hold, or refuse without inserting a row. Caller must not call a provider until this returns."""
        amount = int(amount)
        room_daily_cap = int(room_daily_cap)
        if amount < 0:
            raise ValueError("reservation amount must be >= 0")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            month_used = _charged(conn, "month_key=?", (month,))
            day_used = _charged(conn, "room_id=? AND day_key=?", (room_id, day))
            if month_used + amount > self.monthly_cap_micros:
                conn.execute("ROLLBACK")
                return ReserveResult(False, "monthly", None, amount, month_used, day_used)
            if day_used + amount > room_daily_cap:
                conn.execute("ROLLBACK")
                return ReserveResult(False, "daily", None, amount, month_used, day_used)
            cur = conn.execute(
                """
                INSERT INTO reservations (
                    room_id, bot_id, model, month_key, day_key, reserved_micros, settled_micros,
                    status, input_tokens_est, output_tokens_cap, in_per_million, out_per_million,
                    usage_missing, over_reservation, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, 'open', ?, ?, ?, ?, 0, 0, ?)
                """,
                (
                    room_id, bot_id, model, month, day, amount,
                    int(input_tokens), int(output_cap), int(in_per_million), int(out_per_million),
                    now_iso,
                ),
            )
            conn.execute("COMMIT")
            return ReserveResult(
                True, None, int(cur.lastrowid), amount,
                month_used + amount, day_used + amount,
            )
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def settle(self, reservation_id: int, input_tokens: int | None, output_tokens: int | None,
               now_iso: str, *, usage_missing: bool = False) -> dict:
        """Charge reported usage, capped at the reservation. Missing usage charges the reservation in full.

        Settling an already-settled row returns it unchanged (crash recovery can retry).
        """
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM reservations WHERE id=?", (int(reservation_id),)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise KeyError(reservation_id)
            if row["status"] == "settled":
                conn.execute("ROLLBACK")
                return dict(row)
            missing = bool(usage_missing or input_tokens is None or output_tokens is None)
            over = 0
            if missing:
                charged = int(row["reserved_micros"])
                in_tok = out_tok = None
            else:
                actual = (token_cost_micros(int(input_tokens), int(row["in_per_million"]))
                          + token_cost_micros(int(output_tokens), int(row["out_per_million"])))
                if actual > int(row["reserved_micros"]):
                    over = 1
                    charged = int(row["reserved_micros"])
                else:
                    charged = actual
                in_tok, out_tok = int(input_tokens), int(output_tokens)
            conn.execute(
                """
                UPDATE reservations
                SET status='settled', settled_micros=?, settled_at=?, usage_missing=?,
                    over_reservation=?, input_tokens=?, output_tokens=?
                WHERE id=? AND status='open'
                """,
                (charged, now_iso, 1 if missing else 0, over, in_tok, out_tok, int(reservation_id)),
            )
            conn.execute("COMMIT")
            return dict(conn.execute(
                "SELECT * FROM reservations WHERE id=?", (int(reservation_id),)
            ).fetchone())
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def snapshot(self, *, month: str, day: str | None = None, room_id: str | None = None,
                 room_daily_cap: int | None = None) -> dict:
        conn = self._connect()
        try:
            month_settled, month_open = _split(conn, "month_key=?", (month,))
            out = {
                "month": month,
                "month_cap_micros": self.monthly_cap_micros,
                "month_settled_micros": month_settled,
                "month_open_micros": month_open,
                "month_charged_micros": month_settled + month_open,
                "month_remaining_micros": max(0, self.monthly_cap_micros - month_settled - month_open),
                "open_reservations": int(conn.execute(
                    "SELECT COUNT(*) AS n FROM reservations WHERE status='open' AND month_key=?",
                    (month,),
                ).fetchone()["n"]),
            }
            if room_id is not None and day is not None:
                day_settled, day_open = _split(conn, "room_id=? AND day_key=?", (room_id, day))
                cap = int(room_daily_cap or 0)
                out.update({
                    "day": day,
                    "room_id": room_id,
                    "room_day_cap_micros": cap,
                    "room_day_settled_micros": day_settled,
                    "room_day_open_micros": day_open,
                    "room_day_charged_micros": day_settled + day_open,
                    "room_day_remaining_micros": max(0, cap - day_settled - day_open),
                })
            return out
        finally:
            conn.close()

    def get(self, reservation_id: int) -> dict | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM reservations WHERE id=?", (int(reservation_id),)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()
