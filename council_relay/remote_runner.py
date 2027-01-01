"""Allowlisted runner for subscription CLIs. Stdlib only, so it can be copied alone.

The Linux relay SSHes here and writes one JSON object on stdin. This process
never reads SSH_ORIGINAL_COMMAND and never starts a shell. The prompt is bytes
on the CLI's stdin, not an argument. Binaries come from the local config file,
not from the request.

  python remote_runner.py

Config: COUNCIL_REMOTE_CONFIG, or C:\\ProgramData\\nullink-council\\cli.json
on Windows and /etc/nullink-council/remote-cli.json elsewhere.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

MAX_PROMPT = 48_000
TOOLS = ("codex", "claude", "gemini", "cursor")
FIXED_INSTRUCTION = (
    "Answer the council transcript on stdin in plain text. "
    "Do not edit files, run commands, or call tools."
)
# A read-only Codex sandbox still lets the model read any file its user can read, so council text could ask
# for one. Take the tools away instead. `-c` is used because older CLIs ignore feature names they do not know.
CODEX_NO_TOOLS = tuple(
    part for name in (
        "shell_tool", "unified_exec", "view_image", "multi_agent", "goals", "apps", "plugins",
        "hooks", "browser_use", "computer_use", "image_generation",
    ) for part in ("-c", f"features.{name}=false")
) + ("-c", 'web_search="disabled"')
DROP_ENV = (
    "CODEX_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY",
    "GOOGLE_API_KEY", "CURSOR_API_KEY", "XAI_API_KEY", "DEEPSEEK_API_KEY",
    "LOCAL_LLM_API_KEY",
)
_SIGNED_OUT = (
    "not logged in", "not signed in", "please log in", "please login",
    "login required", "sign in to", "authentication required", "unauthorized",
    "run codex login", "run /login", "no credentials", "auth required",
    "not authenticated", "login with google",
)
_PLAN_LIMIT = (
    "rate limit", "usage limit", "plan limit", "quota", "hit your limit",
    "too many requests", "429", "spend limit", "limit reached", "out of extra usage",
    "resource_exhausted", "insufficient_quota",
)
_BATCH = {".cmd", ".bat", ".ps1"}


def default_config_path() -> Path:
    env = os.environ.get("COUNCIL_REMOTE_CONFIG", "").strip()
    if env:
        return Path(env)
    if os.name == "nt":
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "nullink-council" / "cli.json"
    return Path("/etc/nullink-council/remote-cli.json")


def load_binaries(path: Path | None = None) -> tuple[dict, str]:
    path = path or default_config_path()
    data = json.loads(path.read_text(encoding="utf-8"))
    binaries = data.get("binaries") if isinstance(data, dict) else None
    if not isinstance(binaries, dict):
        raise ValueError("binaries object required")
    workdir = str((data.get("workdir") if isinstance(data, dict) else "") or "")
    clean = {}
    for tool in TOOLS:
        raw = str(binaries.get(tool) or "").strip()
        if raw:
            clean[tool] = raw
    return clean, workdir


def argv_for(tool: str, binary: str) -> list[str]:
    """Fixed argv. The council prompt is not included."""
    _reject_binary(binary)
    if tool == "codex":
        return [
            binary, "exec", "--json", "--sandbox", "read-only",
            "--ask-for-approval", "never", "--skip-git-repo-check",
            "--ephemeral", "--ignore-user-config", *CODEX_NO_TOOLS, "-",
        ]
    if tool == "claude":
        # Chat only: no tools, one turn, deny anything that would prompt.
        return [
            binary, "-p", FIXED_INSTRUCTION, "--permission-mode", "dontAsk",
            "--tools", "", "--max-turns", "1", "--output-format", "text",
        ]
    if tool == "gemini":
        # No --yolo and no auto-edit. Stdin is context; -p is the fixed instruction.
        return [binary, "-p", FIXED_INSTRUCTION, "--output-format", "json"]
    if tool == "cursor":
        # Ask mode is read-only. --force is intentionally absent.
        return [
            binary, "-p", "--mode", "ask", "--output-format", "text",
            "--trust", FIXED_INSTRUCTION,
        ]
    raise ValueError("tool_not_allowed")


def _reject_binary(binary: str) -> None:
    if not binary or any(ch in binary for ch in "\n\r\x00&|<>"):
        raise ValueError("bad_binary")
    if Path(binary).suffix.lower() in _BATCH:
        raise ValueError("batch_shim_refused")


def child_env() -> dict:
    """Drop API keys so a signed-in subscription is not overridden by pay-per-use."""
    env = dict(os.environ)
    for name in DROP_ENV:
        env.pop(name, None)
    return env


def classify(tool: str, code: int, out: str, err: str) -> dict:
    if code == 0:
        text = _answer(tool, out)
        if text:
            return {"v": 1, "status": "ok", "tool": tool, "text": text[:8000]}
        return {"v": 1, "status": "error", "tool": tool, "detail": "empty_answer"}
    blob = f"{err}\n{out[:500]}".lower()
    if any(token in blob for token in _PLAN_LIMIT):
        return {"v": 1, "status": "plan_limit", "tool": tool, "detail": _detail(err or out)}
    if any(token in blob for token in _SIGNED_OUT):
        return {"v": 1, "status": "signed_out", "tool": tool, "detail": _detail(err or out)}
    if code == "timeout":
        return {"v": 1, "status": "timeout", "tool": tool, "detail": "timeout"}
    return {"v": 1, "status": "error", "tool": tool, "detail": _detail(err or out) or f"exit_{code}"}


def _detail(text: str) -> str:
    return " ".join(str(text or "").split())[:200]


def _answer(tool: str, out: str) -> str:
    if tool == "codex":
        text = ""
        for line in (out or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict) or event.get("type") != "item.completed":
                continue
            item = event.get("item") or {}
            if isinstance(item, dict) and item.get("type") == "agent_message":
                text = str(item.get("text") or "")
        return text.strip()
    if tool == "gemini":
        try:
            data = json.loads(out or "{}")
        except json.JSONDecodeError:
            return (out or "").strip()
        if isinstance(data, dict):
            if data.get("error"):
                return ""
            return str(data.get("response") or "").strip()
    return (out or "").strip()


def execute(request: dict, binaries: dict, run, workdir: str = "") -> dict:
    if not isinstance(request, dict):
        return {"v": 1, "status": "error", "tool": "", "detail": "bad_request"}
    tool = str(request.get("tool") or "")
    prompt = request.get("prompt")
    if tool not in TOOLS:
        return {"v": 1, "status": "error", "tool": tool[:32], "detail": "tool_not_allowed"}
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > MAX_PROMPT:
        return {"v": 1, "status": "error", "tool": tool, "detail": "bad_prompt"}
    binary = binaries.get(tool) or ""
    try:
        argv = argv_for(tool, binary)
    except ValueError as exc:
        return {"v": 1, "status": "error", "tool": tool, "detail": str(exc)}
    if any(prompt in part for part in argv):
        return {"v": 1, "status": "error", "tool": tool, "detail": "prompt_leaked_into_argv"}
    timeout = request.get("timeout_seconds") or 180
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        timeout = 180
    try:
        code, out, err = run(argv, prompt, timeout, workdir)
    except subprocess.TimeoutExpired:
        return {"v": 1, "status": "timeout", "tool": tool, "detail": "timeout"}
    except OSError as exc:
        return {"v": 1, "status": "error", "tool": tool, "detail": type(exc).__name__}
    return classify(tool, code, out, err)


def default_run(argv: list[str], prompt: str, timeout: float, workdir: str):
    cwd = workdir or None
    if cwd:
        Path(cwd).mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        argv, input=prompt.encode("utf-8"), cwd=cwd, env=child_env(),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, shell=False, check=False,
    )
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


def main(argv: list[str] | None = None) -> int:
    del argv
    # SSH_ORIGINAL_COMMAND is ignored on purpose. The request is stdin JSON only.
    raw = sys.stdin.buffer.read(MAX_PROMPT + 4096)
    try:
        request = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        result = {"v": 1, "status": "error", "tool": "", "detail": "bad_request"}
    else:
        try:
            binaries, workdir = load_binaries()
        except (OSError, json.JSONDecodeError, ValueError):
            result = {"v": 1, "status": "error", "tool": "", "detail": "remote_config"}
        else:
            result = execute(request, binaries, default_run, workdir)
    sys.stdout.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
