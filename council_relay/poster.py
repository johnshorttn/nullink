"""Post a council reply through Nullink's existing localhost-only A2A endpoint.

No new public route. ``is_localhost`` in server.py rejects any request that
carries a proxy header, so this client sends none and refuses a non-loopback URL.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from council_relay.http_json import ProviderError, request_json

LOOPBACK = {"localhost", "127.0.0.1", "::1"}
MAX_TEXT = 8000


class PostError(Exception):
    pass


def assert_loopback(url: str) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.username or parsed.password or parsed.scheme not in ("http", "https") or host not in LOOPBACK:
        raise PostError("nullink_url must be loopback http(s)")
    try:
        if host != "localhost":
            ipaddress.ip_address(host)
    except ValueError as exc:
        raise PostError("nullink_url must be loopback http(s)") from exc
    return url.rstrip("/")


class Poster:
    def __init__(self, base_url: str, timeout: float = 10.0, opener=None):
        self.base_url = assert_loopback(base_url)
        self.timeout = timeout
        self.opener = opener

    def post(self, agent: str, text: str) -> dict:
        body = {"agent": agent, "text": (text or "").strip()[:MAX_TEXT]}
        if not body["agent"] or not body["text"]:
            raise PostError("empty_post")
        url = self.base_url + "/api/admin/a2a-post"
        try:
            data = request_json(
                "POST", url, body,
                {"Accept": "application/json"},
                self.timeout, opener=self.opener,
            )
        except ProviderError as exc:
            raise PostError(str(exc)) from None
        message = data.get("message") if isinstance(data, dict) else None
        if not isinstance(message, dict) or "id" not in message:
            raise PostError("a2a_post_missing_message")
        return message
