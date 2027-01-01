"""Rooms, mention chains, and the turn runner.

A chain starts only when John sends a message that @mentions someone. Bot
replies may @mention another member and continue that same chain. They cannot
open a new one. Stop and Pause are rows in SQLite, so they survive a restart.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

from nullchat_hub.context import TurnContext, repeat_detected, system_prompt, transcript
from nullchat_hub.db import Clock, Store, iso, messages_after, public_message
from nullchat_hub.ledger import Ledger
from nullchat_hub.mentions import parse_mentions
from nullchat_hub.money import estimate_input_tokens, et_keys, format_dollars, format_micros, parse_usd_micros, worst_case_micros
from nullchat_hub.slack_api import NULLCHAT_MARK, SlackClient, SlackError, render_prompt

log = logging.getLogger("nullchat")

_ID = re.compile(r"^[A-Za-z0-9_.:-]{8,80}$")
_ROOM = re.compile(r"^room_[0-9a-f]{16}$")
REPEAT_TEXT = "The last three replies were nearly the same, so this exchange was stopped. A new message starts a fresh one."


class HubError(Exception):
    def __init__(self, code: str, status: int = 400):
        self.code = code
        self.status = status
        super().__init__(code)


def new_id(prefix: str) -> str:
    return prefix + secrets.token_hex(8)


def cap_text(reason: str, micros: int) -> str:
    amount = format_dollars(micros)
    if reason == "monthly":
        return f"Monthly cap of {amount} reached. This room is paused."
    return f"Daily cap of {amount} reached for this room. This room is paused."


def _clean(text, limit: int, empty_code: str, long_code: str) -> str:
    if not isinstance(text, str):
        raise HubError("bad_request")
    text = text.replace("\x00", "").strip()
    if not text:
        raise HubError(empty_code)
    if len(text) > limit:
        raise HubError(long_code)
    return text


def _members(conn, room_id: str) -> list[str]:
    rows = conn.execute(
        "SELECT bot_id FROM room_members WHERE room_id=? ORDER BY position, bot_id",
        (room_id,),
    ).fetchall()
    return [row["bot_id"] for row in rows]


def _insert_message(conn, *, room_id, speaker, kind, text, created, chain_id=None, idempotency_key=None,
                    meta=None, slack_ts=None) -> dict:
    cur = conn.execute(
        """
        INSERT INTO messages (room_id, speaker, speaker_kind, text, created_at, idempotency_key, chain_id, meta_json, slack_ts)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (room_id, speaker, kind, text, created, idempotency_key, chain_id, json.dumps(meta or {}), slack_ts),
    )
    row = conn.execute("SELECT * FROM messages WHERE id=?", (cur.lastrowid,)).fetchone()
    return dict(row)


def _bot_texts(conn, room_id: str, chain_id: str) -> list[str]:
    """Bot replies in one chain. A new human message opens a new chain, so its repeat window starts empty."""
    rows = conn.execute(
        "SELECT text FROM messages WHERE room_id=? AND chain_id=? AND speaker_kind='bot' ORDER BY id",
        (room_id, chain_id),
    ).fetchall()
    return [row["text"] for row in rows]


def _close_repeat(conn, room_id: str, chain_id: str, stamp: str) -> None:
    _close_chain(conn, chain_id, "repeat", stamp)
    _insert_message(conn, room_id=room_id, speaker="system", kind="system", text=REPEAT_TEXT,
                    created=stamp, chain_id=chain_id)


def _cancel_chain(conn, chain_id: str, reason: str, stamp: str) -> None:
    conn.execute(
        "UPDATE turns SET status='skipped', skip_reason=?, finished_at=? WHERE chain_id=? AND status='pending'",
        (reason, stamp, chain_id),
    )


def _cancel_room(conn, room_id: str, reason: str, stamp: str) -> None:
    conn.execute(
        "UPDATE turns SET status='skipped', skip_reason=?, finished_at=? WHERE room_id=? AND status='pending'",
        (reason, stamp, room_id),
    )
    conn.execute(
        """
        UPDATE chains SET status='closed', close_reason=?, updated_at=?
        WHERE room_id=? AND status='open'
        """,
        (reason, stamp, room_id),
    )


def _close_chain(conn, chain_id: str, reason: str, stamp: str) -> None:
    conn.execute(
        """
        UPDATE chains SET status='closed', close_reason=?, updated_at=?
        WHERE id=? AND status='open'
        """,
        (reason, stamp, chain_id),
    )
    _cancel_chain(conn, chain_id, reason, stamp)


class Hub:
    def __init__(self, settings, keys, adapters, *, clock=None, autostart: bool = False, gate_secret: str = "",
                 slack_tokens=None, slack_client=None):
        self.settings = settings
        self.keys = keys
        self.adapters = adapters
        self.slack_tokens = slack_tokens
        self.slack = slack_client or SlackClient(getattr(settings, "slack_api_base", "https://slack.com/api"))
        self.clock = clock or Clock()
        self.store = Store(settings.db_path, self.clock)
        self.ledger = Ledger(settings.db_path, settings.monthly_cap_micros)
        self.gate_secret = gate_secret or ""
        self._pump = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None
        self.shutting_down = False
        self.store.recover_interrupted()
        if autostart:
            self._thread = threading.Thread(target=self._loop, name="nullchat-turns", daemon=True)
            self._thread.start()

    def shutdown(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        self.store.close()

    # ---- identity (the gate secret). Loopback is not enough. ----
    def identify(self, headers: dict) -> dict | None:
        """`headers` keys are lower-case. A missing or wrong gate secret is anonymous."""
        import hmac
        pairs = {str(key).lower(): value for key, value in headers.items()}
        supplied = str(pairs.get("x-nullchat-gate") or "")
        secret = self.gate_secret
        if not secret or len(supplied) != len(secret):
            return None
        if not hmac.compare_digest(supplied, secret):
            return None
        kind = str(pairs.get("x-nullchat-kind") or "").strip().lower()
        user = str(pairs.get("x-nullchat-user") or "").strip().lower()
        if kind not in ("admin", "owner"):
            return None
        if not re.fullmatch(r"[a-z0-9][a-z0-9._:@-]{0,62}", user):
            return None
        return {"user": user, "kind": kind}

    # ---- rooms ----
    def create_room(self, body: dict) -> dict:
        if not isinstance(body, dict):
            raise HubError("bad_request")
        name = _clean(body.get("name"), 80, "name_required", "name_too_long")
        goal = _clean(body.get("goal"), 500, "goal_required", "goal_too_long")
        mode = str(body.get("mode") or "mention").strip().lower()
        if mode != "mention":
            raise HubError("bad_mode")
        members = self._member_ids(body.get("members") if "members" in body else [])
        daily = self._daily_cap(body.get("daily_cap_usd")) if "daily_cap_usd" in body else self.settings.room_daily_cap_micros
        now = iso(self.clock.now())
        room_id = new_id("room_")

        def fn(conn):
            conn.execute(
                """
                INSERT INTO rooms (id, name, goal, mode, status, pause_reason, daily_cap_micros, created_at, updated_at)
                VALUES (?, ?, ?, 'mention', 'active', NULL, ?, ?, ?)
                """,
                (room_id, name, goal, daily, now, now),
            )
            for position, bot_id in enumerate(members):
                conn.execute(
                    "INSERT INTO room_members (room_id, bot_id, position) VALUES (?, ?, ?)",
                    (room_id, bot_id, position),
                )
            return self._room_out(conn, room_id)

        return self.with_cost(self.store.transaction(fn))

    def update_room(self, room_id: str, body: dict) -> dict:
        self._room_id(room_id)
        if not isinstance(body, dict):
            raise HubError("bad_request")

        def fn(conn):
            room = conn.execute("SELECT * FROM rooms WHERE id=?", (room_id,)).fetchone()
            if room is None:
                return None
            name = room["name"]
            goal = room["goal"]
            daily = room["daily_cap_micros"]
            if "name" in body:
                name = _clean(body.get("name"), 80, "name_required", "name_too_long")
            if "goal" in body:
                goal = _clean(body.get("goal"), 500, "goal_required", "goal_too_long")
            if "mode" in body and str(body.get("mode") or "").strip().lower() != "mention":
                raise HubError("bad_mode")
            if "daily_cap_usd" in body:
                daily = self._daily_cap(body.get("daily_cap_usd"))
            members = None
            if "members" in body:
                members = self._member_ids(body.get("members"))
            stamp = iso(self.clock.now())
            conn.execute(
                "UPDATE rooms SET name=?, goal=?, daily_cap_micros=?, updated_at=? WHERE id=?",
                (name, goal, daily, stamp, room_id),
            )
            if members is not None:
                conn.execute("DELETE FROM room_members WHERE room_id=?", (room_id,))
                for position, bot_id in enumerate(members):
                    conn.execute(
                        "INSERT INTO room_members (room_id, bot_id, position) VALUES (?, ?, ?)",
                        (room_id, bot_id, position),
                    )
            return self._room_out(conn, room_id)

        found = self.store.transaction(fn)
        if found is None:
            raise HubError("not_found", 404)
        return self.with_cost(found)

    def get_room(self, room_id: str) -> dict:
        self._room_id(room_id)

        def fn(conn):
            if conn.execute("SELECT 1 FROM rooms WHERE id=?", (room_id,)).fetchone() is None:
                return None
            return self._room_out(conn, room_id)

        found = self.store.read(fn)
        if found is None:
            raise HubError("not_found", 404)
        return self.with_cost(found)

    def list_rooms(self) -> list[dict]:
        def fn(conn):
            ids = [row["id"] for row in conn.execute("SELECT id FROM rooms ORDER BY created_at, id").fetchall()]
            return [self._room_out(conn, room_id) for room_id in ids]
        return [self.with_cost(room) for room in self.store.read(fn)]

    def set_control(self, room_id: str, status: str) -> dict:
        self._room_id(room_id)
        if status not in ("active", "paused", "stopped"):
            raise HubError("bad_request")
        texts = {
            "paused": "John paused this room.",
            "stopped": "John stopped this room.",
            "active": "John resumed this room.",
        }
        stamp = iso(self.clock.now())

        def fn(conn):
            room = conn.execute("SELECT * FROM rooms WHERE id=?", (room_id,)).fetchone()
            if room is None:
                return None
            if room["status"] == status:
                return self._room_out(conn, room_id)
            reason = None if status == "active" else "user"
            conn.execute(
                "UPDATE rooms SET status=?, pause_reason=?, updated_at=? WHERE id=?",
                (status, reason, stamp, room_id),
            )
            if status != "active":
                _cancel_room(conn, room_id, "room_" + status, stamp)
            _insert_message(conn, room_id=room_id, speaker="system", kind="system", text=texts[status], created=stamp)
            return self._room_out(conn, room_id)

        found = self.store.transaction(fn)
        if found is None:
            raise HubError("not_found", 404)
        return self.with_cost(found)

    # ---- messages ----
    def post_message(self, room_id: str, body: dict, *, via: str = "john") -> tuple[int, dict]:
        self._room_id(room_id)
        if not isinstance(body, dict):
            raise HubError("bad_request")
        text = _clean(body.get("text"), 8000, "empty_message", "message_too_long")
        key = body.get("idempotency_key")
        if key is not None:
            key = str(key).strip()
            if not _ID.fullmatch(key):
                raise HubError("bad_idempotency_key")
        try:
            return self._post(room_id, text, key, via)
        except sqlite3.IntegrityError:
            return self._post(room_id, text, key, via)

    def list_messages(self, room_id: str, after: int, limit: int) -> dict:
        self._room_id(room_id)
        if after < 0 or limit < 1:
            raise HubError("bad_request")
        limit = min(limit, 200)

        def fn(conn):
            if conn.execute("SELECT 1 FROM rooms WHERE id=?", (room_id,)).fetchone() is None:
                return None
            rows = messages_after(conn, room_id, after, limit)
            return {
                "messages": [public_message(row) for row in rows],
                "cursor": rows[-1]["id"] if rows else after,
            }

        found = self.store.read(fn)
        if found is None:
            raise HubError("not_found", 404)
        return found

    def cost(self, room_id: str | None = None) -> dict:
        now = self.clock.now()
        month, day = et_keys(now)
        if room_id is None:
            snap = self.ledger.snapshot(month=month)
            return _public_cost(snap, month=month, day=day)
        self._room_id(room_id)
        room = self.get_room(room_id)
        snap = self.ledger.snapshot(
            month=month, day=day, room_id=room_id,
            room_daily_cap=parse_usd_micros(room["daily_cap_usd"], name="daily_cap_usd"),
        )
        return _public_cost(snap, month=month, day=day, status=room["status"])

    def reconcile(self, reservation_id: int, body: dict | None) -> dict:
        body = body or {}
        if not isinstance(body, dict):
            raise HubError("bad_request")
        row = self.ledger.get(reservation_id)
        if row is None:
            raise HubError("not_found", 404)
        if "input_tokens" in body or "output_tokens" in body:
            try:
                incoming = int(body.get("input_tokens"))
                outgoing = int(body.get("output_tokens"))
            except (TypeError, ValueError) as exc:
                raise HubError("bad_usage") from exc
            if incoming < 0 or outgoing < 0:
                raise HubError("bad_usage")
            settled = self.ledger.settle(reservation_id, incoming, outgoing, iso(self.clock.now()))
        else:
            settled = self.ledger.settle(reservation_id, None, None, iso(self.clock.now()), usage_missing=True)
        return {
            "id": settled["id"],
            "status": settled["status"],
            "reserved_usd": format_micros(settled["reserved_micros"]),
            "settled_usd": format_micros(settled["settled_micros"] or 0),
            "usage_missing": bool(settled["usage_missing"]),
            "over_reservation": bool(settled["over_reservation"]),
        }

    # ---- turns ----
    def pump_once(self) -> bool:
        with self._pump:
            action, turn = self._take_turn()
            if action == "idle":
                return False
            if action == "run":
                try:
                    self._execute(turn)
                except Exception:
                    log.exception("turn %s failed", turn.get("id"))
                    self._abandon(turn)
            return True

    def pump_until_idle(self, limit: int = 100) -> None:
        for _ in range(limit):
            if not self.pump_once():
                return
        raise RuntimeError("turn pump did not go idle")

    def _loop(self) -> None:
        while not self._stop.is_set():
            worked = False
            try:
                worked = self.pump_once()
            except Exception:
                log.exception("turn pump failed")
            if not worked:
                self._wake.wait(0.5)
                self._wake.clear()

    def _post(self, room_id: str, text: str, key: str | None, via: str) -> tuple[int, dict]:
        stamp = iso(self.clock.now())

        def fn(conn):
            room = conn.execute("SELECT * FROM rooms WHERE id=?", (room_id,)).fetchone()
            if room is None:
                return ("missing", None)
            if key:
                existing = conn.execute(
                    "SELECT * FROM messages WHERE room_id=? AND idempotency_key=?",
                    (room_id, key),
                ).fetchone()
                if existing:
                    if existing["text"] != text:
                        return ("conflict", public_message(dict(existing)))
                    return ("replay", public_message(dict(existing)))
            members = _members(conn, room_id)
            mentions: list[str] = []
            if room["status"] == "active":
                mentions = parse_mentions(text, self.settings.bots, members, self.settings.human_id)
                mentions = mentions[: self.settings.max_bot_turns]
            message = _insert_message(
                conn, room_id=room_id, speaker=self.settings.human_id, kind="human", text=text,
                created=stamp, idempotency_key=key, meta={"via": via},
            )
            chain_id = None
            if room["status"] == "active" and mentions:
                chain_id = new_id("chain_")
                conn.execute(
                    """
                    INSERT INTO chains (id, room_id, human_message_id, opened_at, bot_turns, consecutive_b2b, status, updated_at)
                    VALUES (?, ?, ?, ?, 0, 0, 'open', ?)
                    """,
                    (chain_id, room_id, message["id"], stamp, stamp),
                )
                conn.execute("UPDATE messages SET chain_id=? WHERE id=?", (chain_id, message["id"]))
                message["chain_id"] = chain_id
                for bot_id in mentions:
                    conn.execute(
                        """
                        INSERT INTO turns (chain_id, room_id, bot_id, cause, status, created_at)
                        VALUES (?, ?, ?, 'human', 'pending', ?)
                        """,
                        (chain_id, room_id, bot_id, stamp),
                    )
            return ("created", public_message(message))

        kind, payload = self.store.transaction(fn)
        if kind == "missing":
            raise HubError("not_found", 404)
        if kind == "conflict":
            raise HubError("idempotency_conflict", 409)
        if kind == "created":
            self._wake.set()
            return 201, {"message": payload, "replay": False}
        return 200, {"message": payload, "replay": True}

    def _take_turn(self):
        now = self.clock.now()
        stamp = iso(now)

        def fn(conn):
            row = conn.execute(
                """
                SELECT t.* FROM turns t
                JOIN chains c ON c.id = t.chain_id
                WHERE t.status='pending' AND c.status='open'
                AND NOT EXISTS (
                    SELECT 1 FROM turns r WHERE r.chain_id = t.chain_id AND r.status='running'
                )
                ORDER BY t.id LIMIT 1
                """
            ).fetchone()
            if row is None:
                cur = conn.execute(
                    """
                    UPDATE chains SET status='closed', close_reason=COALESCE(close_reason, 'idle'), updated_at=?
                    WHERE status='open'
                    AND NOT EXISTS (
                        SELECT 1 FROM turns t WHERE t.chain_id = chains.id AND t.status IN ('pending', 'running', 'awaiting')
                    )
                    """,
                    (stamp,),
                )
                return ("idle" if cur.rowcount == 0 else "skipped", None)
            turn = dict(row)
            reason = self._skip_reason(conn, turn, now)
            if reason:
                conn.execute(
                    "UPDATE turns SET status='skipped', skip_reason=?, finished_at=? WHERE id=?",
                    (reason, stamp, turn["id"]),
                )
                if reason == "repeat":
                    _close_repeat(conn, turn["room_id"], turn["chain_id"], stamp)
                elif reason in ("time_limit", "max_bot_turns", "max_bot_to_bot"):
                    _close_chain(conn, turn["chain_id"], reason, stamp)
                elif reason in ("room_paused", "room_stopped"):
                    _cancel_room(conn, turn["room_id"], reason, stamp)
                return ("skipped", turn)
            conn.execute(
                "UPDATE turns SET status='running', started_at=? WHERE id=? AND status='pending'",
                (stamp, turn["id"]),
            )
            turn["status"] = "running"
            turn["started_at"] = stamp
            return ("run", turn)

        return self.store.transaction(fn)

    def _skip_reason(self, conn, turn: dict, now: datetime) -> str | None:
        room = conn.execute("SELECT * FROM rooms WHERE id=?", (turn["room_id"],)).fetchone()
        if room is None:
            return "room_missing"
        if room["status"] == "stopped":
            return "room_stopped"
        if room["status"] != "active":
            return "room_paused"
        chain = conn.execute("SELECT * FROM chains WHERE id=?", (turn["chain_id"],)).fetchone()
        if chain is None or chain["status"] != "open":
            return "chain_closed"
        opened = datetime.fromisoformat(chain["opened_at"])
        if (now - opened).total_seconds() > self.settings.chain_limit_seconds:
            return "time_limit"
        if chain["bot_turns"] >= self.settings.max_bot_turns:
            return "max_bot_turns"
        if turn["cause"] == "bot" and chain["consecutive_b2b"] >= self.settings.max_consecutive_b2b:
            return "max_bot_to_bot"
        if repeat_detected(_bot_texts(conn, turn["room_id"], turn["chain_id"]), self.settings.repeat_ratio):
            return "repeat"
        bot = self.settings.bot(turn["bot_id"])
        if bot is None:
            return "unknown_bot"
        since = iso(now - timedelta(hours=1))
        count = conn.execute(
            """
            SELECT COUNT(*) AS n FROM turns
            WHERE bot_id=? AND status IN ('running', 'awaiting', 'done', 'error') AND started_at>=?
            """,
            (bot.id, since),
        ).fetchone()["n"]
        if count >= bot.turns_per_hour:
            return "rate_limit"
        if bot.kind == "slack":
            if not self.settings.slack_channel:
                return "missing_slack_channel"
            if self.slack_tokens is None or not self.slack_tokens.present(bot.id):
                return "missing_slack_token"
            return None
        if self.settings.price_for(bot.model) is None:
            return "unknown_model"
        if not self.keys.present(bot.id):
            return "missing_key"
        return None

    def _execute(self, turn: dict) -> None:
        bot = self.settings.bot(turn["bot_id"])
        room = self.store.read(lambda conn: conn.execute("SELECT * FROM rooms WHERE id=?", (turn["room_id"],)).fetchone())
        if room is None or room["status"] != "active":
            self._mark(turn["id"], "skipped", "room_paused")
            return
        if bot.kind == "slack":
            self._post_slack(turn, bot, dict(room))
            return
        ctx = self._context(turn, bot, dict(room))
        adapter = self.adapters[bot.id]
        payload = adapter.payload_json(ctx) if hasattr(adapter, "payload_json") else json.dumps(adapter.payload(ctx), ensure_ascii=False)
        price = self.settings.price_for(bot.model)
        input_tokens = estimate_input_tokens(payload)
        amount = worst_case_micros(input_tokens, ctx.max_output_tokens, price.in_per_million, price.out_per_million)
        now = self.clock.now()
        month, day = et_keys(now)
        reserved = self.ledger.reserve(
            room_id=turn["room_id"],
            bot_id=bot.id,
            model=bot.model,
            month=month,
            day=day,
            amount=amount,
            input_tokens=input_tokens,
            output_cap=ctx.max_output_tokens,
            in_per_million=price.in_per_million,
            out_per_million=price.out_per_million,
            room_daily_cap=int(room["daily_cap_micros"]),
            now_iso=iso(now),
        )
        if not reserved.ok:
            self._on_cap(turn, reserved.reason, int(room["daily_cap_micros"]))
            return
        try:
            reply = adapter.send(ctx)
        except Exception as exc:
            log.warning("provider error: %s", self.keys.redact(str(exc)))
            self.ledger.settle(reserved.reservation_id, None, None, iso(self.clock.now()), usage_missing=True)
            self._record_error(turn, reserved.reservation_id, bot.name)
            return
        usage = reply.usage
        if usage is None or not usage.complete():
            self.ledger.settle(reserved.reservation_id, None, None, iso(self.clock.now()), usage_missing=True)
        else:
            self.ledger.settle(
                reserved.reservation_id, usage.input_tokens, usage.output_tokens, iso(self.clock.now()),
            )
        self._record_reply(turn, reply.text or "", reserved.reservation_id)

    def _context(self, turn: dict, bot, room: dict) -> TurnContext:
        limit = self.settings.history_messages

        def fn(conn):
            members = _members(conn, room["id"])
            rows = conn.execute(
                """
                SELECT * FROM (
                    SELECT * FROM messages WHERE room_id=? ORDER BY id DESC LIMIT ?
                ) ORDER BY id ASC
                """,
                (room["id"], limit),
            ).fetchall()
            return members, [dict(row) for row in rows]

        members, rows = self.store.read(fn)
        labels = []
        for bot_id in members:
            member = self.settings.bot(bot_id)
            labels.append(f"{member.name} ({member.id})" if member else bot_id)
        system = system_prompt(
            name=bot.name,
            persona=bot.persona,
            room_name=room["name"],
            goal=room["goal"],
            members=labels,
            max_output_tokens=min(bot.max_output_tokens, self.settings.reply_max_tokens),
        )
        lines = [(self._speaker(row["speaker"], row["speaker_kind"]), row["text"]) for row in rows]
        text = transcript(lines, max_messages=limit, max_chars=self.settings.history_chars)
        return TurnContext(
            bot_id=bot.id,
            model=bot.model,
            system=system,
            transcript=text,
            max_output_tokens=min(bot.max_output_tokens, self.settings.reply_max_tokens),
        )

    def _record_reply(self, turn: dict, text: str, reservation_id: int | None, slack_ts: str | None = None) -> None:
        text = text.replace("\x00", "").strip()
        if len(text) > 16000:
            text = text[:16000]
        now = self.clock.now()
        stamp = iso(now)
        bot = self.settings.bot(turn["bot_id"])

        def fn(conn):
            chain = conn.execute("SELECT * FROM chains WHERE id=?", (turn["chain_id"],)).fetchone()
            room = conn.execute("SELECT * FROM rooms WHERE id=?", (turn["room_id"],)).fetchone()
            _insert_message(
                conn, room_id=turn["room_id"], speaker=bot.id, kind="bot", text=text or "(no text)",
                created=stamp, chain_id=turn["chain_id"], slack_ts=slack_ts,
            )
            bot_turns = int(chain["bot_turns"]) + 1
            consecutive = int(chain["consecutive_b2b"]) + 1 if turn["cause"] == "bot" else 0
            conn.execute(
                "UPDATE chains SET bot_turns=?, consecutive_b2b=?, updated_at=? WHERE id=?",
                (bot_turns, consecutive, stamp, chain["id"]),
            )
            conn.execute(
                """
                UPDATE turns SET status='done', reservation_id=?, finished_at=? WHERE id=?
                """,
                (reservation_id, stamp, turn["id"]),
            )
            if chain["status"] != "open" or room["status"] != "active":
                _cancel_chain(conn, chain["id"], "chain_closed", stamp)
                return
            opened = datetime.fromisoformat(chain["opened_at"])
            if (now - opened).total_seconds() > self.settings.chain_limit_seconds:
                _close_chain(conn, chain["id"], "time_limit", stamp)
                return
            if repeat_detected(_bot_texts(conn, turn["room_id"], turn["chain_id"]), self.settings.repeat_ratio):
                _close_repeat(conn, turn["room_id"], chain["id"], stamp)
                return
            if bot_turns >= self.settings.max_bot_turns:
                _close_chain(conn, chain["id"], "max_bot_turns", stamp)
                return
            if consecutive >= self.settings.max_consecutive_b2b:
                _close_chain(conn, chain["id"], "max_bot_to_bot", stamp)
                return
            members = _members(conn, turn["room_id"])
            targets = parse_mentions(text, self.settings.bots, members, bot.id)
            slots = self.settings.max_bot_turns - bot_turns
            b2b_slots = self.settings.max_consecutive_b2b - consecutive
            added = 0
            for target in targets:
                if added >= slots or added >= b2b_slots:
                    break
                busy = conn.execute(
                    """
                    SELECT 1 FROM turns
                    WHERE chain_id=? AND bot_id=? AND status IN ('pending', 'running')
                    """,
                    (chain["id"], target),
                ).fetchone()
                if busy:
                    continue
                conn.execute(
                    """
                    INSERT INTO turns (chain_id, room_id, bot_id, cause, status, created_at)
                    VALUES (?, ?, ?, 'bot', 'pending', ?)
                    """,
                    (chain["id"], turn["room_id"], target, stamp),
                )
                added += 1
            still = conn.execute(
                "SELECT 1 FROM turns WHERE chain_id=? AND status IN ('pending', 'running')",
                (chain["id"],),
            ).fetchone()
            if still is None:
                _close_chain(conn, chain["id"], "idle", stamp)

        self.store.transaction(fn)
        self._wake.set()

    def _post_slack(self, turn: dict, bot, room: dict) -> None:
        """Post only the lines since this agent last spoke. No budget reservation."""
        token = self.slack_tokens.reveal(bot.id) if self.slack_tokens else None
        if not token or not self.settings.slack_channel:
            self._mark(turn["id"], "skipped", "missing_slack_token")
            return
        lines, last_id = self.store.read(lambda conn: self._slack_delta(conn, room["id"], bot.id))
        text = render_prompt(
            room_id=room["id"], chain_id=turn["chain_id"], turn_id=int(turn["id"]),
            user_id=self.settings.slack_user_id(bot.id),
            lines=[(self._speaker(row["speaker"], row["speaker_kind"]), row["text"]) for row in lines],
        )
        thread = self.store.read(lambda conn: self._slack_thread(conn, room["id"]))
        try:
            ts = self.slack.post_message(token, self.settings.slack_channel, text, thread_ts=thread)
        except SlackError as exc:
            log.warning("slack post failed: %s", self.slack_tokens.redact(str(exc)))
            self._mark(turn["id"], "skipped", "slack_post_failed")
            return

        def fn(conn):
            if not thread:
                conn.execute(
                    """
                    INSERT INTO slack_threads (room_id, channel, thread_ts, created_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(room_id) DO NOTHING
                    """,
                    (room["id"], self.settings.slack_channel, ts, iso(self.clock.now())),
                )
            conn.execute(
                """
                INSERT INTO slack_cursors (room_id, bot_id, last_message_id) VALUES (?, ?, ?)
                ON CONFLICT(room_id, bot_id) DO UPDATE SET last_message_id=excluded.last_message_id
                """,
                (room["id"], bot.id, int(last_id)),
            )
            conn.execute(
                "UPDATE turns SET status='awaiting', finished_at=NULL WHERE id=? AND status='running'",
                (turn["id"],),
            )

        self.store.transaction(fn)

    def _slack_thread(self, conn, room_id: str) -> str | None:
        row = conn.execute("SELECT thread_ts FROM slack_threads WHERE room_id=?", (room_id,)).fetchone()
        return row["thread_ts"] if row else None

    def _slack_delta(self, conn, room_id: str, bot_id: str) -> tuple[list, int]:
        """Messages after this agent last spoke, and after the last prompt we already posted."""
        spoke = conn.execute(
            """
            SELECT id FROM messages
            WHERE room_id=? AND speaker=? AND speaker_kind='bot'
            ORDER BY id DESC LIMIT 1
            """,
            (room_id, bot_id),
        ).fetchone()
        cursor = conn.execute(
            "SELECT last_message_id FROM slack_cursors WHERE room_id=? AND bot_id=?",
            (room_id, bot_id),
        ).fetchone()
        after = max(int(spoke["id"]) if spoke else 0, int(cursor["last_message_id"]) if cursor else 0)
        rows = conn.execute(
            "SELECT * FROM messages WHERE room_id=? AND id>? ORDER BY id",
            (room_id, after),
        ).fetchall()
        rows = [dict(row) for row in rows][-self.settings.history_messages:]
        last_id = rows[-1]["id"] if rows else after
        return rows, last_id

    def ingest_slack_reply(self, *, bot_id: str, channel: str, thread_ts: str, ts: str, text: str) -> dict:
        """A router-forwarded reply. Stored even when the chain has expired; it cannot open a new chain."""
        bot = self.settings.bot(bot_id)
        if bot is None or bot.kind != "slack":
            raise HubError("unknown_bot", 404)
        text = (text or "").replace("\x00", "").strip()
        if not ts or not thread_ts or not channel:
            raise HubError("bad_request")
        if text.startswith(NULLCHAT_MARK):
            return {"ignored": "prompt_echo"}

        def lookup(conn):
            room = conn.execute(
                "SELECT room_id FROM slack_threads WHERE channel=? AND thread_ts=?",
                (channel, thread_ts),
            ).fetchone()
            if room is None:
                return None
            existing = conn.execute(
                "SELECT * FROM messages WHERE room_id=? AND slack_ts=?",
                (room["room_id"], ts),
            ).fetchone()
            turn = conn.execute(
                """
                SELECT * FROM turns
                WHERE room_id=? AND bot_id=? AND status='awaiting'
                ORDER BY id DESC LIMIT 1
                """,
                (room["room_id"], bot_id),
            ).fetchone()
            return room["room_id"], (dict(existing) if existing else None), (dict(turn) if turn else None)

        found = self.store.read(lookup)
        if found is None:
            raise HubError("unknown_thread", 404)
        room_id, existing, turn = found
        if existing:
            return {"replay": True, "message_id": existing["id"]}
        if not text:
            raise HubError("empty_message")
        if turn is None:
            stamp = iso(self.clock.now())

            def orphan(conn):
                row = _insert_message(
                    conn, room_id=room_id, speaker=bot.id, kind="bot", text=text[:16000],
                    created=stamp, slack_ts=ts,
                )
                return row["id"]

            try:
                message_id = self.store.transaction(orphan)
            except sqlite3.IntegrityError:
                return {"replay": True}
            self._wake.set()
            return {"ok": True, "message_id": message_id, "continued": False}
        self._record_reply(turn, text, None, slack_ts=ts)
        chain = self.store.read(lambda conn: conn.execute(
            "SELECT status, close_reason FROM chains WHERE id=?", (turn["chain_id"],)
        ).fetchone())
        continued = bool(chain and chain["status"] == "open")
        return {"ok": True, "continued": continued, "close_reason": None if chain is None else chain["close_reason"]}

    def _record_error(self, turn: dict, reservation_id: int, name: str) -> None:
        stamp = iso(self.clock.now())

        def fn(conn):
            conn.execute(
                """
                UPDATE turns SET status='error', reservation_id=?, skip_reason='provider_error', finished_at=?
                WHERE id=?
                """,
                (reservation_id, stamp, turn["id"]),
            )
            _insert_message(
                conn, room_id=turn["room_id"], speaker="system", kind="system",
                text=f"{name} did not answer (provider error).", created=stamp, chain_id=turn["chain_id"],
            )

        self.store.transaction(fn)

    def _on_cap(self, turn: dict, reason: str, daily_cap: int) -> None:
        stamp = iso(self.clock.now())
        amount = self.settings.monthly_cap_micros if reason == "monthly" else daily_cap
        text = cap_text(reason or "daily", amount)
        skip = "cap_" + (reason or "daily")

        def fn(conn):
            conn.execute(
                "UPDATE turns SET status='skipped', skip_reason=?, finished_at=? WHERE id=? AND status='running'",
                (skip, stamp, turn["id"]),
            )
            room = conn.execute("SELECT * FROM rooms WHERE id=?", (turn["room_id"],)).fetchone()
            if room is not None and room["status"] == "active":
                conn.execute(
                    "UPDATE rooms SET status='paused', pause_reason=?, updated_at=? WHERE id=?",
                    (skip, stamp, turn["room_id"]),
                )
                _insert_message(
                    conn, room_id=turn["room_id"], speaker="system", kind="system",
                    text=text, created=stamp,
                )
            _cancel_room(conn, turn["room_id"], skip, stamp)

        self.store.transaction(fn)

    def _mark(self, turn_id: int, status: str, reason: str) -> None:
        stamp = iso(self.clock.now())

        def fn(conn):
            conn.execute(
                "UPDATE turns SET status=?, skip_reason=?, finished_at=? WHERE id=? AND status='running'",
                (status, reason, stamp, turn_id),
            )

        self.store.transaction(fn)

    def _abandon(self, turn: dict) -> None:
        """The provider may already have been called. If a hold is open, charge it in full."""
        stamp = iso(self.clock.now())

        def fn(conn):
            row = conn.execute("SELECT * FROM turns WHERE id=?", (turn["id"],)).fetchone()
            if row is None or row["status"] != "running":
                return None
            conn.execute(
                "UPDATE turns SET status='error', skip_reason='internal', finished_at=? WHERE id=?",
                (stamp, turn["id"]),
            )
            return row["reservation_id"]

        reservation_id = self.store.transaction(fn)
        if reservation_id:
            current = self.ledger.get(int(reservation_id))
            if current and current["status"] == "open":
                self.ledger.settle(int(reservation_id), None, None, stamp, usage_missing=True)

    def _speaker(self, speaker: str, kind: str) -> str:
        if kind == "system" or speaker == "system":
            return "System"
        if kind == "human" or speaker == self.settings.human_id:
            return self.settings.human_name
        bot = self.settings.bot(speaker)
        return bot.name if bot else speaker

    def _member_ids(self, raw) -> list[str]:
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise HubError("bad_members")
        chosen = []
        for item in raw:
            bot_id = str(item or "").strip()
            if self.settings.bot(bot_id) is None:
                raise HubError("unknown_bot")
            if bot_id in chosen:
                raise HubError("duplicate_member")
            chosen.append(bot_id)
        return chosen

    def _daily_cap(self, raw) -> int:
        try:
            micros = parse_usd_micros(raw, name="daily_cap_usd")
        except ValueError as exc:
            raise HubError("bad_daily_cap") from exc
        if micros < 1 or micros > self.settings.monthly_cap_micros:
            raise HubError("bad_daily_cap")
        return micros

    def _room_id(self, room_id: str) -> None:
        if not isinstance(room_id, str) or not _ROOM.fullmatch(room_id):
            raise HubError("not_found", 404)

    def _room_out(self, conn, room_id: str) -> dict:
        room = dict(conn.execute("SELECT * FROM rooms WHERE id=?", (room_id,)).fetchone())
        members = _members(conn, room_id)
        return {
            "id": room["id"],
            "name": room["name"],
            "goal": room["goal"],
            "mode": room["mode"],
            "status": room["status"],
            "pause_reason": room["pause_reason"],
            "daily_cap_usd": format_micros(room["daily_cap_micros"]),
            "members": members,
            "created": room["created_at"],
            "updated": room["updated_at"],
        }

    def with_cost(self, room: dict) -> dict:
        """Attach the live ledger. Call this after the write transaction has committed."""
        month, day = et_keys(self.clock.now())
        snap = self.ledger.snapshot(
            month=month, day=day, room_id=room["id"],
            room_daily_cap=parse_usd_micros(room["daily_cap_usd"], name="daily_cap_usd"),
        )
        room = dict(room)
        room["cost"] = _public_cost(snap, month=month, day=day, status=room["status"])
        return room


def _public_cost(snap: dict, *, month: str, day: str, status: str | None = None) -> dict:
    out = {
        "timezone": "America/New_York",
        "month": month,
        "day": day,
        "month_cap_usd": format_micros(snap["month_cap_micros"]),
        "month_settled_usd": format_micros(snap["month_settled_micros"]),
        "month_open_usd": format_micros(snap["month_open_micros"]),
        "month_charged_usd": format_micros(snap["month_charged_micros"]),
        "month_remaining_usd": format_micros(snap["month_remaining_micros"]),
        "open_reservations": snap["open_reservations"],
    }
    if "room_day_cap_micros" in snap:
        out.update({
            "room_id": snap["room_id"],
            "room_day_cap_usd": format_micros(snap["room_day_cap_micros"]),
            "room_day_settled_usd": format_micros(snap["room_day_settled_micros"]),
            "room_day_open_usd": format_micros(snap["room_day_open_micros"]),
            "room_day_charged_usd": format_micros(snap["room_day_charged_micros"]),
            "room_day_remaining_usd": format_micros(snap["room_day_remaining_micros"]),
        })
    if status is not None:
        out["status"] = status
    return out
