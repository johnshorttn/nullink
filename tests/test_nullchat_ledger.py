"""Hard cap: reserve before the call, settle after, never past $25 or the room day.

Includes two connections racing, and a hold left open the way a crash between
reserve and settle would leave it.
"""
from __future__ import annotations

import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

from nullchat_hub.config import from_dict
from nullchat_hub.ledger import Ledger
from nullchat_hub.money import HARD_MONTHLY_MICROS, et_keys, token_cost_micros, worst_case_micros

PRICE_IN = 1_000_000  # $1 / 1e6 tokens → 1 micro-USD per token
PRICE_OUT = 1_000_000


def _ledger(path, cap):
    return Ledger(path, cap)


class MoneyTests(unittest.TestCase):
    def test_token_cost_rounds_up_and_worst_case_adds_output_cap(self):
        self.assertEqual(token_cost_micros(1, PRICE_IN), 1)
        self.assertEqual(token_cost_micros(0, PRICE_IN), 0)
        # $0.15 / 1e6 tokens is 150_000 micros per million. 2 tokens ceil to 1 micro.
        self.assertEqual(token_cost_micros(2, 150_000), 1)
        self.assertEqual(worst_case_micros(10, 600, PRICE_IN, PRICE_OUT), 610)

    def test_new_york_month_boundary_winter_and_summer(self):
        # 2026-01-01 04:59 UTC is still 2025-12-31 in New York (EST, UTC-5).
        self.assertEqual(et_keys(datetime(2026, 1, 1, 4, 59, tzinfo=timezone.utc)), ("2025-12", "2025-12-31"))
        self.assertEqual(et_keys(datetime(2026, 1, 1, 5, 0, tzinfo=timezone.utc)), ("2026-01", "2026-01-01"))
        # 2026-07-01 03:59 UTC is still 2026-06-30 in New York (EDT, UTC-4).
        self.assertEqual(et_keys(datetime(2026, 7, 1, 3, 59, tzinfo=timezone.utc)), ("2026-06", "2026-06-30"))
        self.assertEqual(et_keys(datetime(2026, 7, 1, 4, 0, tzinfo=timezone.utc)), ("2026-07", "2026-07-01"))

    def test_monthly_cap_cannot_be_configured_above_25(self):
        base = {
            "roster": {"bots": [{"id": "claude", "name": "Claude", "kind": "api", "provider": "anthropic", "model": "m"}]},
            "prices": {"m": {"in": "1", "out": "1"}},
        }
        with self.assertRaises(ValueError):
            from_dict({**base, "monthly_cap_usd": "25.01"})
        cfg = from_dict({**base, "monthly_cap_usd": "25.00"})
        self.assertEqual(cfg.monthly_cap_micros, HARD_MONTHLY_MICROS)
        cfg = from_dict({**base, "monthly_cap_usd": "10.00", "room_daily_cap_usd": "0.50"})
        self.assertEqual(cfg.monthly_cap_micros, 10_000_000)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "hub.sqlite")
        self.cap = 1_000
        self.ledger = _ledger(self.path, self.cap)

    def tearDown(self):
        self.tmp.cleanup()

    def _reserve(self, ledger, amount, room="room-a", day="2026-12-12", month="2026-12", daily=10_000):
        return ledger.reserve(
            room_id=room, bot_id="claude", model="m", month=month, day=day, amount=amount,
            input_tokens=1, output_cap=1, in_per_million=PRICE_IN, out_per_million=PRICE_OUT,
            room_daily_cap=daily, now_iso="2026-12-12T18:00:00+00:00",
        )

    def test_exact_fit_is_allowed_and_one_micro_over_is_refused_with_no_row(self):
        ok = self._reserve(self.ledger, 1_000)
        self.assertTrue(ok.ok)
        self.assertEqual(ok.reservation_id, 1)
        refused = self._reserve(self.ledger, 1)
        self.assertFalse(refused.ok)
        self.assertEqual(refused.reason, "monthly")
        self.assertIsNone(refused.reservation_id)
        snap = self.ledger.snapshot(month="2026-12")
        self.assertEqual(snap["month_charged_micros"], 1_000)
        self.assertEqual(snap["open_reservations"], 1)
        # The refused attempt did not insert a second row.
        self.assertIsNone(self.ledger.get(2))

    def test_room_daily_cap_is_per_room_and_monthly_is_global(self):
        daily = _ledger(self.path, 100_000)
        first = self._reserve(daily, 400, room="room-a", daily=500)
        self.assertTrue(first.ok)
        # Same room, same day: 400 + 200 > 500.
        same = self._reserve(daily, 200, room="room-a", daily=500)
        self.assertEqual((same.ok, same.reason), (False, "daily"))
        # Other room still has its own $daily budget, and the month is nowhere near full.
        other = self._reserve(daily, 200, room="room-b", daily=500)
        self.assertTrue(other.ok)
        # Fill the month from room-b until the global cap refuses room-a even with daily left.
        # 400 + 200 = 600 so far. Cap is 100_000, so use a tighter ledger.
        tight = _ledger(str(Path(self.tmp.name) / "tight.sqlite"), 1_000)
        self.assertTrue(self._reserve(tight, 800, room="room-a", daily=10_000).ok)
        blocked = self._reserve(tight, 300, room="room-b", daily=10_000)
        self.assertEqual((blocked.ok, blocked.reason), (False, "monthly"))

    def test_settle_releases_the_difference_and_missing_usage_keeps_the_hold(self):
        held = self._reserve(self.ledger, 800)
        settled = self.ledger.settle(held.reservation_id, 10, 20, "2026-12-12T18:01:00+00:00")
        # 10 + 20 tokens at 1 micro each.
        self.assertEqual(settled["settled_micros"], 30)
        self.assertEqual(settled["usage_missing"], 0)
        snap = self.ledger.snapshot(month="2026-12", day="2026-12-12", room_id="room-a", room_daily_cap=10_000)
        self.assertEqual(snap["month_settled_micros"], 30)
        self.assertEqual(snap["month_open_micros"], 0)
        self.assertEqual(snap["month_remaining_micros"], 970)
        # A second hold can use what was released.
        self.assertTrue(self._reserve(self.ledger, 900).ok)

        fresh = _ledger(str(Path(self.tmp.name) / "missing.sqlite"), 500)
        missing = self._reserve(fresh, 500)
        charged = fresh.settle(missing.reservation_id, None, None, "2026-12-12T18:02:00+00:00", usage_missing=True)
        self.assertEqual(charged["settled_micros"], 500)
        self.assertEqual(charged["usage_missing"], 1)
        self.assertFalse(self._reserve(fresh, 1).ok)
        # Settling again is a no-op, not a second charge.
        again = fresh.settle(missing.reservation_id, 0, 0, "2026-12-12T18:03:00+00:00")
        self.assertEqual(again["settled_micros"], 500)

    def test_usage_above_the_reservation_cannot_raise_the_charge(self):
        held = self._reserve(self.ledger, 100)
        settled = self.ledger.settle(held.reservation_id, 10_000, 10_000, "2026-12-12T18:01:00+00:00")
        self.assertEqual(settled["settled_micros"], 100)
        self.assertEqual(settled["over_reservation"], 1)
        snap = self.ledger.snapshot(month="2026-12")
        self.assertEqual(snap["month_charged_micros"], 100)
        self.assertLessEqual(snap["month_charged_micros"], self.cap)

    def test_open_reservation_counts_until_reconciled(self):
        """Crash after COMMIT and before settle: the hold stays, on a new connection too."""
        held = self._reserve(self.ledger, 700)
        self.assertEqual(held.reserved_micros, 700)
        # No settle. A new ledger object is a new process on the same file.
        restarted = _ledger(self.path, self.cap)
        snap = restarted.snapshot(month="2026-12")
        self.assertEqual(snap["month_open_micros"], 700)
        self.assertEqual(snap["month_charged_micros"], 700)
        self.assertFalse(self._reserve(restarted, 400).ok)
        restarted.settle(held.reservation_id, 5, 5, "2026-12-12T19:00:00+00:00")
        self.assertEqual(restarted.snapshot(month="2026-12")["month_charged_micros"], 10)
        self.assertTrue(self._reserve(restarted, 400).ok)

    def test_december_spend_does_not_count_in_january(self):
        dec = et_keys(datetime(2026, 1, 1, 4, 59, tzinfo=timezone.utc))
        jan = et_keys(datetime(2026, 1, 1, 5, 0, tzinfo=timezone.utc))
        self.assertEqual(dec, ("2025-12", "2025-12-31"))
        self.assertTrue(self._reserve(self.ledger, 800, month=dec[0], day=dec[1], daily=1_000).ok)
        jan_snap = self.ledger.snapshot(month=jan[0], day=jan[1], room_id="room-a", room_daily_cap=1_000)
        self.assertEqual(jan_snap["month_charged_micros"], 0)
        self.assertEqual(jan_snap["room_day_charged_micros"], 0)
        dec_snap = self.ledger.snapshot(month=dec[0], day=dec[1], room_id="room-a", room_daily_cap=1_000)
        self.assertEqual(dec_snap["month_charged_micros"], 800)
        self.assertEqual(dec_snap["room_day_charged_micros"], 800)
        # The new day and month can spend again.
        self.assertTrue(self._reserve(self.ledger, 800, month=jan[0], day=jan[1], daily=1_000).ok)

    def test_parallel_reserves_cannot_pass_the_cap(self):
        for amount, cap, threads, expect in (
            (600, 1_000, 8, 1),
            (30, 100, 10, 3),
        ):
            path = str(Path(self.tmp.name) / f"race-{amount}-{cap}.sqlite")
            ledger = _ledger(path, cap)
            barrier = threading.Barrier(threads)
            results = []
            lock = threading.Lock()

            def worker():
                barrier.wait()
                result = self._reserve(ledger, amount, daily=cap)
                with lock:
                    results.append(result.ok)

            jobs = [threading.Thread(target=worker) for _ in range(threads)]
            for job in jobs:
                job.start()
            for job in jobs:
                job.join()
            self.assertEqual(sum(1 for ok in results if ok), expect)
            snap = ledger.snapshot(month="2026-12")
            self.assertEqual(snap["month_charged_micros"], expect * amount)
            self.assertLessEqual(snap["month_charged_micros"], cap)


if __name__ == "__main__":
    unittest.main()
