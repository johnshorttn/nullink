"""Slack Web API for room threads, and the signature on replies forwarded by the router.

Bot tokens are read from files. They are never logged. chat.postMessage errors
are scrubbed before they become an exception or a log line.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request

from nullchat_hub.secrets import KeyStore, SecretValue, header_secrets, read_key_file, redact, resolve_key_path

NULLCHAT_MARK = "nullchat:v1"
_MAX_SKEW = 300


class SlackError(Exception):
    def __init__(self, status, message: str):
        self.status = status
        super().__init__(f"{status}: {message}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SlackError(code, "redirect_refused")


_OPENER = urllib.request.build_opener(_NoRedirect)


class SlackClient:
    def __init__(self, api_base: str = "https://slack.com/api", opener=None):
        self.api_base = (api_base or "https://slack.com/api").rstrip("/")
        self.opener = opener

    def post_message(self, token: str, channel: str, text: str, thread_ts: str | None = None) -> str:
        """Post as the bot. Returns the message ts. The first post in a room has no thread_ts."""
        payload = {"channel": channel, "text": text}
        if thread_ts:
            payload["thread_ts"] = thread_ts
        data = json.dumps(payload).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "nullchat-hub/0.1",
        }
        req = urllib.request.Request(
            self.api_base + "/chat.postMessage", data=data, headers=headers, method="POST",
        )
        secrets = header_secrets(headers)
        open_fn = self.opener or _OPENER.open
        try:
            with open_fn(req, timeout=30) as resp:
                raw = resp.read()
        except SlackError:
            raise
        except urllib.error.HTTPError as exc:
            body = exc.read()[:500].decode("utf-8", "replace")
            raise SlackError(exc.code, redact(body, secrets)) from None
        except urllib.error.URLError as exc:
            raise SlackError("network", redact(str(exc.reason), secrets)) from None
        try:
            parsed = json.loads(raw.decode("utf-8") or "{}")
        except json.JSONDecodeError as exc:
            raise SlackError("bad_json", "slack returned non-json") from exc
        if not isinstance(parsed, dict) or not parsed.get("ok") or not parsed.get("ts"):
            err = parsed.get("error") if isinstance(parsed, dict) else "bad_json"
            raise SlackError("slack", redact(str(err), secrets))
        return str(parsed["ts"])


def load_slack_tokens(settings, environ=None) -> KeyStore:
    values: dict[str, SecretValue | None] = {}
    for bot_id, item in (settings.slack_tokens or {}).items():
        path = resolve_key_path(item.get("token_file") or "", item.get("token_file_env") or "", environ)
        values[bot_id] = read_key_file(path)
    return KeyStore(values)


def read_hook_secret(path: str) -> str:
    if not path:
        return ""
    secret = read_key_file(path)
    return secret.reveal() if secret else ""


def sign_hook(secret: str, timestamp: str, body: bytes) -> str:
    base = b"v0:" + timestamp.encode("utf-8") + b":" + body
    return "v0=" + hmac.new(secret.encode("utf-8"), base, hashlib.sha256).hexdigest()


def verify_hook(secret: str, timestamp: str, body: bytes, signature: str, now: float | None = None) -> bool:
    """Slack-style v0 HMAC. The timestamp must be within five minutes."""
    if not secret or not timestamp.isdigit() or not str(signature).startswith("v0="):
        return False
    if abs((time.time() if now is None else now) - int(timestamp)) > _MAX_SKEW:
        return False
    expected = sign_hook(secret, timestamp, body)
    return hmac.compare_digest(expected, signature)


def render_prompt(*, room_id: str, chain_id: str, turn_id: int, user_id: str, lines: list[tuple[str, str]]) -> str:
    """What the hub posts: a marker, an @mention of this agent, and only the new lines."""
    header = f"{NULLCHAT_MARK} room={room_id} chain={chain_id} turn={turn_id}"
    body_lines = [f"{name}: {text}" for name, text in lines]
    while body_lines and sum(len(line) + 1 for line in body_lines) > 3500:
        body_lines.pop(0)
    parts = [header]
    if user_id:
        parts.append(f"<@{user_id}>")
    if body_lines:
        parts.append("\n".join(body_lines))
    parts.append("Reply in this thread with only your answer. Do not repeat the nullchat:v1 line.")
    return "\n".join(parts)
