"""Route one council message to seated adapters and post their replies."""
from __future__ import annotations

import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

from council_relay import audit
from council_relay.adapters.base import Reply
from council_relay.config import SSH_TOOL, Config, Participant
from council_relay.context import estimate_tokens, trim
from council_relay.messages import read_new
from council_relay.policy import (
    Spend, add_spend, add_turn, allow_rate, classify, command_of, cost_usd, mentions_of,
    pair_blocked, rollover, select_responders, would_exceed, would_exceed_turns, RoomMessage,
)
from council_relay.remote_runner import MAX_PROMPT
from council_relay.secrets import load_secret, redact, redact_known, secret_present
from council_relay.ssh_cli import MachineQueue, run_ssh

_CAP_LABEL = {
    "cap_room_daily": "room daily",
    "cap_provider_daily": "provider daily",
    "cap_monthly": "monthly",
    "cap_sub_daily": "subscription daily turns",
    "cap_sub_seat_daily": "seat daily turns",
    "cap_sub_monthly": "subscription monthly turns",
}

_SIGN_IN = {
    "codex": "codex login",
    "claude": "claude, then /login",
    "gemini": "gemini, then Sign in with Google",
    "cursor": "agent login",
}


# A cloud run that cannot be read must not keep its seat busy for ever.
ASYNC_MAX_AGE_SEC = 6 * 3600
ASYNC_MAX_FAILING_SEC = 3600
ASYNC_GONE = (404, 410)


class StateError(Exception):
    """state.json exists but cannot be used. It holds the spend caps and /stop, so never start without it."""


class Relay:
    def __init__(self, cfg: Config, adapters: dict, poster, audit_path, state_path,
                 clock=None, transport=None, inline_remote=False):
        self.cfg = cfg
        self.adapters = adapters
        self.poster = poster
        self.audit_path = Path(audit_path)
        self.state_path = Path(state_path)
        self.clock = clock or (lambda: __import__("time").time())
        self.transport = transport or run_ssh
        self.inline_remote = inline_remote
        self.lock = threading.RLock()  # guards spend and state.json; SSH workers and the main loop both change them
        self.spend = self._load()
        self.history: list[RoomMessage] = []
        self.stop = False
        self.reload_requested = False
        self.queues: dict[str, MachineQueue] = {}
        self._init_queues()

    def _now(self) -> float:
        return float(self.clock())

    def _stamp(self) -> tuple[str, str]:
        moment = datetime.fromtimestamp(self._now(), timezone.utc)
        return moment.strftime("%Y-%m-%d"), moment.strftime("%Y-%m")

    def _load(self) -> Spend:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("not an object")
            return Spend.from_dict(data)
        except FileNotFoundError:
            return Spend()
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            raise StateError(
                f"{self.state_path} cannot be read ({type(exc).__name__}). It holds the spend totals and the /stop "
                "flag, so the relay will not start without it. Repair it, or move it away to start from zero."
            ) from exc

    def save(self) -> None:
        with self.lock:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            # mkstemp: a name of its own per save, mode 0600.
            fd, tmp = tempfile.mkstemp(dir=self.state_path.parent, prefix=self.state_path.name + ".")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(json.dumps(self.spend.to_dict(), indent=2) + "\n")
                os.replace(tmp, self.state_path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise

    def record(self, **event) -> None:
        key = ""
        participant = self.cfg.participant(str(event.get("participant") or ""))
        if participant is not None:
            key = load_secret(participant.key_env, participant.key_file) or ""
        audit.write(self.audit_path, event, [key] if key else [])

    def _remember(self, msg: RoomMessage) -> None:
        if any(item.id == msg.id for item in self.history[-8:]):
            return
        self.history.append(msg)
        extra = len(self.history) - self.cfg.context_messages
        if extra > 0:
            self.history = self.history[extra:]

    def _rollover(self) -> None:
        rollover(self.spend, *self._stamp())

    def line_for(self, msg: RoomMessage) -> str:
        kind = classify(msg, self.cfg.participants)
        if kind.kind == "human":
            who = self.cfg.human_name
        else:
            who = msg.prefix or kind.speaker or "agent"
        return f"[{who}] {msg.body}"

    def system_prompt(self, seat: Participant) -> str:
        names = ", ".join(p.name for p in self.cfg.enabled_participants()) or "(none)"
        persona = seat.persona or "Be concise and speak only for yourself."
        return (
            f"You are {seat.name}, seated in {self.cfg.human_name}'s private Nullink council. "
            f"{persona} "
            "Reply in plain text. Do not prefix your own name. "
            f"Other seats: {names}. "
            "Write @Name only when that seat should answer next. "
            "A human stops the relay with /stop."
        )

    def transcript(self, trigger: RoomMessage) -> str:
        lines = [self.line_for(item) for item in self.history]
        trigger_line = self.line_for(trigger)
        return trim(lines, self.cfg.context_token_budget, trigger_line)

    def handle(self, msg: RoomMessage) -> None:
        with self.lock:
            self._handle(msg)

    def _handle(self, msg: RoomMessage) -> None:
        if msg.session_id != self.cfg.room:
            return
        if msg.id in self.spend.handled_ids:
            return
        self.spend.handled_ids.append(msg.id)
        self.save()
        self._remember(msg)
        if not self.cfg.enabled:
            return
        self._rollover()
        kind = classify(msg, self.cfg.participants)
        if kind.kind in ("control", "ignore"):
            return
        speaker_id = None
        if kind.kind == "human":
            cmd = command_of(msg.body)
            if cmd == "stop":
                self.spend.halted = True
                self._notice("Relay stopped. Send /resume to continue.")
                self.record(event="command", command="stop", message_id=msg.id)
                self.save()
                return
            if cmd == "resume":
                self.spend.halted = False
                self.spend.turns_since_human = 0
                self.spend.recent_speakers = []
                self._notice("Relay resumed.")
                self.record(event="command", command="resume", message_id=msg.id)
                self.save()
                return
            self.spend.turns_since_human = 0
            self.spend.recent_speakers = []
        else:
            speaker_id = kind.participant_id
            if msg.id not in self.spend.posted_ids:
                self.spend.turns_since_human += 1
                self.spend.recent_speakers.append(speaker_id or kind.speaker or "external")
        if self.spend.halted:
            self.record(event="skip", reason="halted", message_id=msg.id)
            self.save()
            return
        if self.spend.turns_since_human >= self.cfg.max_turns or pair_blocked(
                self.spend.recent_speakers, self.cfg.loop_pair_limit):
            self.record(event="skip", reason="loop", message_id=msg.id,
                        turns=self.spend.turns_since_human)
            self.save()
            return
        mentions = mentions_of(msg.body, self.cfg.participants)
        responders = select_responders(self.cfg, self.spend, speaker_id, mentions)
        if not responders:
            if mentions is not None:
                self.record(event="skip", reason="not_seated", message_id=msg.id)
            self.save()
            return
        for pid in responders:
            if self.spend.turns_since_human >= self.cfg.max_turns or pair_blocked(
                    self.spend.recent_speakers, self.cfg.loop_pair_limit):
                self.record(event="skip", reason="loop", message_id=msg.id, participant=pid)
                break
            self._dispatch(pid, msg)
        self.save()

    def _dispatch(self, pid: str, msg: RoomMessage) -> None:
        seat = self.cfg.participant(pid)
        adapter = self.adapters.get(pid)
        if seat is None or adapter is None:
            self.record(event="skip", reason="no_adapter", participant=pid, message_id=msg.id)
            return
        if seat.key_required and not secret_present(seat.key_env, seat.key_file):
            self.record(event="skip", reason="no_key", participant=pid,
                        provider=seat.provider, message_id=msg.id)
            return
        if adapter.kind == "async" and pid in self.spend.async_runs:
            self.record(event="skip", reason="busy", participant=pid,
                        provider=seat.provider, message_id=msg.id)
            return
        system = self.system_prompt(seat)
        transcript = self.transcript(msg)
        if seat.subscription:
            self._submit_ssh(seat, system, transcript, msg)
            return
        estimate = self._estimate(seat, system, transcript)
        reason = would_exceed(self.cfg, self.spend, seat.provider, estimate)
        if reason:
            self._cap_notice(reason)
            self.record(event="skip", reason=reason, participant=pid, provider=seat.provider,
                        message_id=msg.id, cost_usd=_money(estimate))
            return
        if not allow_rate(self.spend, self._now(), self.cfg.rate_limit, self.cfg.rate_window_sec):
            self.record(event="skip", reason="rate", participant=pid,
                        provider=seat.provider, message_id=msg.id)
            return
        if adapter.kind == "async":
            self._submit_async(seat, adapter, system, transcript, estimate, msg)
            return
        if seat.provider == "codex":
            seat.options.setdefault("workdir", self.cfg.state_dir)
        self._reserve(seat, estimate)
        try:
            reply = adapter.complete(system, transcript, seat)
        except Exception as exc:
            kept = self._failed_charge(seat, estimate, exc)
            self.record(event="call", status="error", participant=pid, provider=seat.provider,
                        model=seat.model, message_id=msg.id, error=_err(exc), cost_usd=_money(kept))
            return
        self._finish_sync(seat, reply, msg, estimate)

    def _reserve(self, seat: Participant, estimate: float) -> None:
        """Charge the estimate before the call, on disk too, so a crash mid-call cannot lose it."""
        add_spend(self.spend, seat.provider, estimate)
        self.save()

    def _failed_charge(self, seat: Participant, estimate: float, exc: Exception) -> float:
        """Release the reservation only if the call was certainly not billed. Returns what stays charged."""
        if not _unbilled(exc):
            return estimate
        add_spend(self.spend, seat.provider, -estimate)
        return 0.0

    def _estimate(self, seat: Participant, system: str, transcript: str) -> float:
        prompt = estimate_tokens(system) + estimate_tokens(transcript)
        estimate = cost_usd(self.cfg, seat.provider, prompt, seat.max_output_tokens)
        return max(estimate, self.cfg.fallback(seat.provider))

    def _finish_sync(self, seat: Participant, reply: Reply, msg: RoomMessage, reserved: float) -> None:
        actual = cost_usd(
            self.cfg, seat.provider, reply.prompt_tokens, reply.completion_tokens,
            fallback_if_empty=True,
        )
        add_spend(self.spend, seat.provider, actual - reserved)
        self.record(
            event="call", status="ok", participant=seat.id, provider=seat.provider,
            model=reply.model or seat.model, message_id=msg.id,
            prompt_tokens=reply.prompt_tokens, completion_tokens=reply.completion_tokens,
            cost_usd=_money(actual),
        )
        if reply.text.strip():
            self._post_seat(seat, reply.text)

    def _submit_async(self, seat, adapter, system, transcript, estimate, msg) -> None:
        known = self.spend.async_agents.get(seat.id) or {}
        prompt = (
            system + "\n\nCouncil transcript:\n" + transcript
            + "\n\nReply in plain text for the council room. Do not open a pull request."
        )
        self._reserve(seat, estimate)
        try:
            job = adapter.submit(prompt, seat, known.get("agent_id") or None)
        except Exception as exc:
            status = getattr(exc, "status", "")
            reason = "busy" if str(status) == "409" else "error"
            kept = self._failed_charge(seat, estimate, exc)
            if status in ASYNC_GONE:
                self.spend.async_agents.pop(seat.id, None)  # deleted agent: launch a new one next time
            self.record(event="call", status=reason, participant=seat.id, provider=seat.provider,
                        model=seat.model, message_id=msg.id, error=_err(exc), cost_usd=_money(kept))
            return
        agent_id = str(job.get("agent_id") or "")
        run_id = str(job.get("run_id") or "")
        if not agent_id or not run_id:
            self.record(event="call", status="error", participant=seat.id, provider=seat.provider,
                        message_id=msg.id, error="missing_run", cost_usd=_money(estimate))
            return
        self.spend.async_agents[seat.id] = {"agent_id": agent_id}
        self.spend.async_runs[seat.id] = {
            "agent_id": agent_id, "run_id": run_id, "reserved": estimate, "trigger_id": msg.id,
            "submitted_at": self._now(),
        }
        self.record(event="call", status="submitted", participant=seat.id, provider=seat.provider,
                    model=seat.model, message_id=msg.id, run_id=run_id, cost_usd=_money(estimate))

    def poll_async(self) -> None:
        """Main loop only. Provider requests run without the lock; every state change takes it."""
        if not self.spend.async_runs:
            return
        with self.lock:
            self._rollover()
        for pid, run in list(self.spend.async_runs.items()):
            seat = self.cfg.participant(pid)
            adapter = self.adapters.get(pid)
            if seat is None or adapter is None or not hasattr(adapter, "poll"):
                with self.lock:
                    self.spend.async_runs.pop(pid, None)
                continue
            try:
                result = adapter.poll(seat, run["agent_id"], run["run_id"])
            except Exception as exc:
                with self.lock:
                    self._poll_failed(pid, seat, run, exc)
                continue
            if result.state == "pending":
                with self.lock:
                    run.pop("failing_since", None)
                    run.pop("failures", None)
                    if self._run_age(run) >= ASYNC_MAX_AGE_SEC:
                        self._drop_run(pid, seat, run, "expired", "did not finish in time")
                continue
            archived = self._agent_archived(adapter, seat, run["agent_id"])
            with self.lock:
                self._finish_run(pid, seat, run, result)
                if archived:
                    self.spend.async_agents.pop(pid, None)
        self.save()

    def _run_age(self, run: dict) -> float:
        # Runs saved before submitted_at existed start their age at the first poll.
        return self._now() - float(run.setdefault("submitted_at", self._now()))

    def _poll_failed(self, pid: str, seat: Participant, run: dict, exc: Exception) -> None:
        now = self._now()
        run["failures"] = int(run.get("failures") or 0) + 1
        failing = now - float(run.setdefault("failing_since", now))
        self.record(event="call", status="error", participant=pid, provider=seat.provider,
                    error=_err(exc), run_id=run.get("run_id"), failures=run["failures"])
        if getattr(exc, "status", None) in ASYNC_GONE:
            self._drop_run(pid, seat, run, "gone", "no longer exists")
        elif failing >= ASYNC_MAX_FAILING_SEC or self._run_age(run) >= ASYNC_MAX_AGE_SEC:
            self._drop_run(pid, seat, run, "unreachable", "could not be checked")

    def _drop_run(self, pid: str, seat: Participant, run: dict, reason: str, why: str) -> None:
        """Free the seat. The reservation stays charged: the run may have been billed."""
        self.spend.async_runs.pop(pid, None)
        self.spend.async_agents.pop(pid, None)  # may be deleted or still busy; the next turn launches a new one
        self.record(event="call", status="dropped", participant=pid, provider=seat.provider,
                    message_id=run.get("trigger_id"), run_id=run.get("run_id"), error=reason,
                    cost_usd=_money(run.get("reserved") or 0.0))
        if not self.spend.halted and self.cfg.enabled:
            self._notice(f"{seat.name}'s cloud run {why}, so it was dropped. Mention @{seat.name} to try again.")

    def _finish_run(self, pid: str, seat: Participant, run: dict, result) -> None:
        reserved = float(run.get("reserved") or 0.0)
        used = result.prompt_tokens > 0 or result.completion_tokens > 0
        if result.state == "done" or used:
            actual = cost_usd(
                self.cfg, seat.provider, result.prompt_tokens, result.completion_tokens,
                fallback_if_empty=True,
            )
        else:
            actual = reserved  # failed with unknown usage: keep the reservation
        add_spend(self.spend, seat.provider, actual - reserved)
        self.spend.async_runs.pop(pid, None)
        if result.state != "done":
            self.record(event="call", status="error", participant=pid, provider=seat.provider,
                        message_id=run.get("trigger_id"), run_id=run.get("run_id"),
                        error=result.detail or "failed", cost_usd=_money(actual))
            return
        posted = bool(result.text) and not self.spend.halted and self.cfg.enabled
        self.record(
            event="call", status="ok" if posted else "discarded",
            participant=pid, provider=seat.provider, model=seat.model,
            message_id=run.get("trigger_id"), run_id=run.get("run_id"),
            prompt_tokens=result.prompt_tokens, completion_tokens=result.completion_tokens,
            cost_usd=_money(actual),
        )
        if posted:
            self._post_seat(seat, result.text)

    def _agent_archived(self, adapter, seat, agent_id: str) -> bool:
        try:
            return adapter.agent_status(seat, agent_id) == "ARCHIVED"
        except Exception:
            return False

    def _post_seat(self, seat: Participant, text: str) -> None:
        # Second layer: a seat must not repeat a configured key into the room, whoever it belongs to.
        keys = [load_secret(p.key_env, p.key_file) for p in self.cfg.participants]
        text = redact_known(text, [key for key in keys if key])
        try:
            message = self.poster.post(seat.name, text.strip())
        except Exception as exc:
            self.record(event="post_failed", participant=seat.id, provider=seat.provider, error=_err(exc))
            return
        mid = int(message.get("id") or 0)
        if mid:
            self.spend.posted_ids.append(mid)
        self.spend.turns_since_human += 1
        self.spend.recent_speakers.append(seat.id)

    def _notice(self, text: str) -> None:
        try:
            message = self.poster.post("Council", text)
        except Exception as exc:
            self.record(event="post_failed", participant="council", error=_err(exc))
            return
        mid = int(message.get("id") or 0)
        if mid:
            self.spend.posted_ids.append(mid)

    def _cap_notice(self, reason: str) -> None:
        if self.spend.cap_notices.get(reason) == self.spend.day:
            return
        self.spend.cap_notices[reason] = self.spend.day
        label = _CAP_LABEL.get(reason, reason)
        if reason.startswith("cap_sub"):
            self._notice(
                f"Subscription turn cap reached ({label}). "
                f"Limits are {self.cfg.subscription_seat_daily_turns} turns/day per seat, "
                f"{self.cfg.subscription_daily_turns} turns/day on this relay, "
                f"and {self.cfg.subscription_monthly_turns} turns/month."
            )
            return
        self._notice(
            f"Spend cap reached ({label}). "
            f"Limits are ${self.cfg.room_daily_usd:.2f}/day for this room, "
            f"${self.cfg.provider_daily_usd:.2f}/day per provider, "
            f"and ${self.cfg.monthly_usd:.2f}/month."
        )

    def bootstrap(self, path: Path) -> None:
        """Remember the log position without answering history."""
        path = Path(path)
        messages, offset, lineno = read_new(path, 0, 0)
        room = [m for m in messages if m.session_id == self.cfg.room]
        with self.lock:
            self.history = room[-self.cfg.context_messages:]
            if self.spend.bootstrapped:
                return
            self.spend.offset = offset
            self.spend.lineno = lineno
            self.spend.bootstrapped = True
            self.save()

    def drain(self, path: Path) -> int:
        path = Path(path)
        if not self.spend.bootstrapped:
            self.bootstrap(path)
            return 0
        messages, offset, lineno = read_new(path, self.spend.offset, self.spend.lineno)
        handled = 0
        for msg in messages:
            if msg.session_id != self.cfg.room:
                continue
            self.handle(msg)
            handled += 1
        with self.lock:
            self.spend.offset = offset
            self.spend.lineno = lineno
            self.save()
        return handled

    def has_async(self) -> bool:
        return bool(self.spend.async_runs)

    def _init_queues(self) -> None:
        self.queues = {
            name: MachineQueue(machine.concurrency, machine.queue_max, inline=self.inline_remote)
            for name, machine in self.cfg.machines.items()
        }

    def _submit_ssh(self, seat: Participant, system: str, transcript: str, msg: RoomMessage) -> None:
        tool = SSH_TOOL.get(seat.provider, "")
        machine = self.cfg.machine_for(seat.machine)
        if not tool or machine is None:
            self.record(event="skip", reason="machine_disabled", participant=seat.id,
                        provider=seat.provider, message_id=msg.id)
            return
        if not machine.enabled:
            self.record(event="skip", reason="machine_disabled", participant=seat.id,
                        provider=seat.provider, message_id=msg.id)
            return
        if self.spend.sub_blocked.get(seat.id) == self.spend.day:
            self.record(event="skip", reason="plan_limit", participant=seat.id,
                        provider=seat.provider, message_id=msg.id, billing="turns")
            return
        reason = would_exceed_turns(self.cfg, self.spend, seat.id)
        if reason:
            self._cap_notice(reason)
            self.record(event="skip", reason=reason, participant=seat.id, provider=seat.provider,
                        message_id=msg.id, billing="turns", turns=self.spend.sub_day_turns)
            return
        if not allow_rate(self.spend, self._now(), self.cfg.rate_limit, self.cfg.rate_window_sec):
            self.record(event="skip", reason="rate", participant=seat.id,
                        provider=seat.provider, message_id=msg.id)
            return
        prompt = (system + "\n\nCouncil transcript:\n" + transcript)[-MAX_PROMPT:]
        queue = self.queues.get(machine.id)
        if queue is None:
            self.record(event="skip", reason="machine_disabled", participant=seat.id, message_id=msg.id)
            return

        def job():
            try:
                result = self.transport(machine, tool, prompt, machine.timeout_seconds)
            except Exception as exc:
                result = {"status": "error", "tool": tool, "detail": _err(exc)}
            self._on_remote(seat.id, msg.id, tool, result)

        if not queue.submit(job):
            self._ssh_notice(seat, tool, machine, "queue_full")
            self.record(event="skip", reason="queue_full", participant=seat.id,
                        provider=seat.provider, message_id=msg.id, billing="turns")
            return
        if not self.inline_remote:
            self.record(event="call", status="queued", participant=seat.id, provider=seat.provider,
                        model=tool, message_id=msg.id, billing="turns", cost_usd=0)

    def _on_remote(self, seat_id: str, message_id: int, tool: str, result: dict) -> None:
        with self.lock:
            self._rollover()
            seat = self.cfg.participant(seat_id)
            machine = self.cfg.machine_for(seat.machine) if seat else None
            status = str((result or {}).get("status") or "error")
            if seat is None or machine is None:
                self.record(event="call", status="error", participant=seat_id, error="missing_seat",
                            message_id=message_id, billing="turns")
                self.save()
                return
            if status in ("ok", "plan_limit", "timeout"):
                add_turn(self.spend, seat.id)
            if status == "plan_limit":
                self.spend.sub_blocked[seat.id] = self.spend.day
            posted = status == "ok" and bool((result or {}).get("text")) and not self.spend.halted and self.cfg.enabled
            self.record(
                event="call", status="ok" if posted else status, participant=seat.id,
                provider=seat.provider, model=tool, message_id=message_id, billing="turns",
                turns=1 if status in ("ok", "plan_limit", "timeout") else 0, cost_usd=0,
                error="" if posted else str((result or {}).get("detail") or status)[:200],
            )
            if posted:
                self._post_seat(seat, str(result.get("text") or ""))
            elif not self.spend.halted and self.cfg.enabled:
                self._ssh_notice(seat, tool, machine, status)
            self.save()

    def _ssh_notice(self, seat: Participant, tool: str, machine, status: str) -> None:
        host = machine.host
        if status == "signed_out":
            text = (
                f"{seat.name} is signed out on {host}. "
                f"Sign in on that Windows session ({_SIGN_IN.get(tool, tool)}), then mention @{seat.name} again."
            )
        elif status == "plan_limit":
            text = (
                f"{seat.name} hit its subscription limit on {host}. "
                "This seat stays quiet until the next UTC day."
            )
        elif status == "timeout":
            text = f"{seat.name} timed out on {host} after {int(machine.timeout_seconds)}s."
        elif status == "queue_full":
            text = f"{seat.name} is busy on {host}; the queue is full. Try again in a little while."
        else:
            text = f"{seat.name} failed on {host}. The audit log has the status, not the prompt."
        self._notice(text)

    def reload(self, cfg: Config, adapters: dict) -> None:
        with self.lock:
            self.cfg = cfg
            self.adapters = adapters
            self._init_queues()


def _money(value: float) -> float:
    return round(float(value), 6)


def _unbilled(exc: Exception) -> bool:
    """True only when the provider cannot have charged for the call."""
    if getattr(exc, "unsent", False) or isinstance(exc, (FileNotFoundError, PermissionError)):
        return True  # never sent, or the local CLI could not be started
    if str(exc) == "missing_key":
        return True  # the adapter stopped before building a request
    status = getattr(exc, "status", None)
    # A 4xx is a refusal. 408 is a timeout, so work may have started.
    return isinstance(status, int) and 400 <= status < 500 and status != 408


def _err(exc: Exception) -> str:
    status = getattr(exc, "status", None)
    if status not in (None, ""):
        return f"provider_{status}"
    return redact(str(exc))[:300]
