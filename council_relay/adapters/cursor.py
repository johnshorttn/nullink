"""Cursor Cloud Agents API v1.

Launch a durable agent, add a follow-up run, then read run status. The final
assistant text is the run's ``result``. Token counts come from the usage
endpoint. v1 webhooks are not generally available, and a public receiver would
leave the Nullink gate, so an in-flight run is checked on a slow timer
(at least 15 seconds) and only while that run exists.

Auth is ``Authorization: Bearer``. The key is never written to the audit log.
``autoCreatePR`` defaults off. With no repository, the API starts a no-repo agent.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import quote

from council_relay.config import Participant
from council_relay.http_json import ProviderError, request_json
from council_relay.secrets import load_secret

ACTIVE = {"CREATING", "RUNNING", "WAITING_FOR_BACKGROUND_WORK"}
TERMINAL_OK = {"FINISHED"}


@dataclass
class CursorPoll:
    state: str  # pending, done, error
    text: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    detail: str = ""


class CursorAdapter:
    kind = "async"

    def __init__(self, seat: Participant, opener=None):
        self.seat = seat
        self.opener = opener

    def _headers(self, participant: Participant) -> dict:
        key = load_secret(participant.key_env, participant.key_file)
        if not key:
            raise ProviderError("auth", "missing_key", unsent=True)
        return {"Authorization": f"Bearer {key}"}

    def _url(self, participant: Participant, path: str) -> str:
        base = (participant.base_url or "https://api.cursor.com").rstrip("/")
        return base + path

    def submit(self, prompt: str, participant: Participant, agent_id: str | None) -> dict:
        headers = self._headers(participant)
        if agent_id:
            data = request_json(
                "POST", self._url(participant, f"/v1/agents/{quote(agent_id)}/runs"),
                {"prompt": {"text": prompt}}, headers,
                participant.timeout_seconds, opener=self.opener,
            )
            run = data.get("run") or {}
            return {"agent_id": agent_id, "run_id": str(run.get("id") or "")}
        payload = {
            "prompt": {"text": prompt},
            "name": f"Nullink council {participant.name}",
            "autoCreatePR": bool(participant.options.get("auto_create_pr", False)),
            "mode": str(participant.options.get("cursor_mode") or "plan"),
        }
        model = participant.model
        if model:
            payload["model"] = {"id": model}
        repo = str(participant.options.get("repository") or "").strip()
        if repo:
            payload["repos"] = [{
                "url": repo,
                "startingRef": str(participant.options.get("starting_ref") or "main"),
            }]
        data = request_json(
            "POST", self._url(participant, "/v1/agents"), payload, headers,
            participant.timeout_seconds, opener=self.opener,
        )
        agent = data.get("agent") or {}
        run = data.get("run") or {}
        return {"agent_id": str(agent.get("id") or ""), "run_id": str(run.get("id") or "")}

    def poll(self, participant: Participant, agent_id: str, run_id: str) -> CursorPoll:
        headers = self._headers(participant)
        run = request_json(
            "GET",
            self._url(participant, f"/v1/agents/{quote(agent_id)}/runs/{quote(run_id)}"),
            None, headers, participant.timeout_seconds, opener=self.opener,
        )
        status = str(run.get("status") or "")
        if status in ACTIVE or not status:
            return CursorPoll("pending", detail=status or "pending")
        usage = self._usage(participant, headers, agent_id, run_id)
        if status not in TERMINAL_OK:
            # A failed run may still have used tokens; zero counts mean "unknown", not "free".
            return CursorPoll(
                "error", detail=status,
                prompt_tokens=int(usage.get("inputTokens") or 0),
                completion_tokens=int(usage.get("outputTokens") or 0),
            )
        return CursorPoll(
            "done",
            text=str(run.get("result") or "").strip(),
            prompt_tokens=int(usage.get("inputTokens") or 0),
            completion_tokens=int(usage.get("outputTokens") or 0),
            detail=status,
        )

    def agent_status(self, participant: Participant, agent_id: str) -> str:
        headers = self._headers(participant)
        data = request_json(
            "GET", self._url(participant, f"/v1/agents/{quote(agent_id)}"),
            None, headers, participant.timeout_seconds, opener=self.opener,
        )
        return str(data.get("status") or "")

    def _usage(self, participant, headers, agent_id, run_id) -> dict:
        try:
            data = request_json(
                "GET",
                self._url(participant, f"/v1/agents/{quote(agent_id)}/usage?runId={quote(run_id)}"),
                None, headers, participant.timeout_seconds, opener=self.opener,
            )
        except ProviderError:
            return {}
        total = data.get("totalUsage") if isinstance(data, dict) else None
        return total if isinstance(total, dict) else {}
