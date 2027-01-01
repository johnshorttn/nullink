"""Drive Codex with ``codex exec`` as the relay user, not the root master worker.

Official non-interactive path (OpenAI Codex CLI):

  codex exec --json --sandbox read-only --ask-for-approval never \\
      --skip-git-repo-check --ephemeral --ignore-user-config -

The prompt is written to stdin so it does not appear in the process list.
``CODEX_API_KEY`` is placed only in the child environment. The sandbox is
read-only, which blocks writes but not reads, so the command, file and web tools
are switched off as well (``CODEX_NO_TOOLS``). This is a chat seat, not
``nullink-master-worker``.

``codex_profile=legacy`` matches the argv already used by master_worker.py
(global flags before ``exec``) for an older CLI that lacks ``--ephemeral``.
Authentication is ``CODEX_API_KEY`` for that child, or a ``codex login`` that
lives in this user's ``CODEX_HOME``.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
from pathlib import Path

from council_relay.adapters.base import Reply
from council_relay.config import Participant
from council_relay.http_json import ProviderError
from council_relay.remote_runner import CODEX_NO_TOOLS
from council_relay.secrets import load_secret, redact


class CodexAdapter:
    kind = "sync"

    def __init__(self, seat: Participant, runner=None):
        self.seat = seat
        self.runner = runner or default_runner

    def complete(self, system: str, transcript: str, participant: Participant) -> Reply:
        key = load_secret(participant.key_env, participant.key_file)
        prompt = system + "\n\nCouncil transcript:\n" + transcript + "\n"
        workdir = str(participant.options.get("workdir") or "")
        code, out, err = self.runner(
            argv(participant), prompt, key, workdir, participant.timeout_seconds,
        )
        text, usage = parse_exec_output(out)
        if code != 0 and not text:
            raise ProviderError(code, redact((err or out)[-400:], [key or ""]))
        return Reply(
            text=text.strip(),
            prompt_tokens=int(usage.get("input_tokens") or 0),
            completion_tokens=int(usage.get("output_tokens") or 0),
            model=str(participant.model or "codex"),
            provider="codex",
        )


def argv(participant: Participant) -> list[str]:
    binary = str(participant.options.get("codex_bin") or "codex")
    profile = str(participant.options.get("codex_profile") or "current")
    if profile == "legacy":
        # Same shape as master_worker.argv, with a read-only sandbox.
        return [
            binary, "--sandbox", "read-only", "--ask-for-approval", "never",
            "exec", "--json", "--skip-git-repo-check", *CODEX_NO_TOOLS, "-",
        ]
    return [
        binary, "exec", "--json", "--sandbox", "read-only",
        "--ask-for-approval", "never", "--skip-git-repo-check",
        "--ephemeral", "--ignore-user-config", *CODEX_NO_TOOLS, "-",
    ]


def parse_exec_output(raw: str) -> tuple[str, dict]:
    text = ""
    usage: dict = {}
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        kind = event.get("type")
        if kind == "item.completed":
            item = event.get("item") or {}
            if isinstance(item, dict) and item.get("type") == "agent_message":
                text = str(item.get("text") or "")
        elif kind == "turn.completed":
            raw_usage = event.get("usage") or {}
            if isinstance(raw_usage, dict):
                usage = raw_usage
        elif kind == "turn.failed" and not text:
            err = event.get("error") or {}
            message = err.get("message") if isinstance(err, dict) else ""
            raise ProviderError("turn_failed", redact(str(message)[:300]))
    return text, usage


def default_runner(argv: list[str], prompt: str, key: str | None,
                   workdir: str, timeout: float) -> tuple[int, str, str]:
    home = workdir or str(Path.home())
    Path(home).mkdir(parents=True, exist_ok=True)
    codex_home = Path(home) / "codex-home"
    codex_home.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": home,
        "CODEX_HOME": str(codex_home),
        "LANG": "C.UTF-8",
    }
    if key:
        env["CODEX_API_KEY"] = key
    proc = subprocess.Popen(
        argv, cwd=home, env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(prompt.encode("utf-8"), timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)
        raise ProviderError("timeout", "codex exec timed out") from None
    return proc.returncode or 0, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
