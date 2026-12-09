"""SSH from the Linux relay to a Tailscale Windows host. No shell on this side.

The remote command is the fixed token ``council-remote``. The prompt travels
as JSON on stdin. A forced command on the Windows OpenSSH server is what
actually runs; this client never forwards a council message as a shell line.
"""
from __future__ import annotations

import json
import subprocess
import threading

from council_relay.remote_runner import MAX_PROMPT

REMOTE_COMMAND = "council-remote"


def ssh_argv(machine) -> list[str]:
    host = machine.host
    user = machine.user
    if not host or not user or host.startswith("-") or user.startswith("-"):
        raise ValueError("bad ssh target")
    port = int(machine.port)
    connect = max(1, int(machine.connect_timeout))
    return [
        machine.ssh_bin or "ssh",
        "-T",
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "PreferredAuthentications=publickey",
        "-o", f"ConnectTimeout={connect}",
        "-o", f"UserKnownHostsFile={machine.known_hosts}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-i", machine.identity_file,
        "-p", str(port),
        f"{user}@{host}",
        REMOTE_COMMAND,
    ]


def run_ssh(machine, tool: str, prompt: str, timeout: float) -> dict:
    if len(prompt) > MAX_PROMPT:
        prompt = prompt[-MAX_PROMPT:]
    payload = json.dumps({
        "v": 1, "tool": tool, "prompt": prompt, "timeout_seconds": timeout,
    }).encode("utf-8")
    argv = ssh_argv(machine)
    if prompt and any(prompt in part for part in argv):
        return {"status": "error", "tool": tool, "detail": "prompt_leaked_into_argv"}
    try:
        proc = subprocess.run(
            argv, input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=float(timeout) + float(machine.connect_timeout) + 5,
            shell=False, check=False,
        )
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "tool": tool, "detail": "timeout"}
    except OSError:
        return {"status": "error", "tool": tool, "detail": "ssh_start_failed"}
    text = proc.stdout.decode("utf-8", "replace").strip()
    try:
        data = json.loads(text or "{}")
    except json.JSONDecodeError:
        return {"status": "error", "tool": tool, "detail": f"ssh_exit_{proc.returncode}"}
    if not isinstance(data, dict):
        return {"status": "error", "tool": tool, "detail": "bad_response"}
    data.setdefault("tool", tool)
    return data


class MachineQueue:
    """One queue per remote machine. Jobs wait until a slot under the cap is free."""

    def __init__(self, concurrency: int = 1, max_pending: int = 4, inline: bool = False):
        self.concurrency = max(1, min(2, int(concurrency)))
        self.max_pending = max(1, min(8, int(max_pending)))
        self.inline = inline
        self._cv = threading.Condition()
        self.pending = 0
        self.running = 0
        self.threads: list[threading.Thread] = []

    def submit(self, fn) -> bool:
        if self.inline:
            if self.pending >= self.max_pending:
                return False
            self.pending += 1
            self.running += 1
            try:
                fn()
            finally:
                self.pending -= 1
                self.running -= 1
            return True
        with self._cv:
            if self.pending >= self.max_pending:
                return False
            self.pending += 1

        def run():
            with self._cv:
                while self.running >= self.concurrency:
                    self._cv.wait()
                self.running += 1
            try:
                fn()
            finally:
                with self._cv:
                    self.running -= 1
                    self.pending -= 1
                    self._cv.notify_all()

        thread = threading.Thread(target=run, daemon=True)
        self.threads.append(thread)
        thread.start()
        return True
