"""JSON HTTP for provider APIs. Redirects are refused so a key cannot follow one."""
from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request

from council_relay.secrets import header_secrets, redact


class ProviderError(Exception):
    def __init__(self, status, message: str, unsent: bool = False):
        self.status = status
        self.unsent = unsent  # True only when the request certainly never reached the provider
        super().__init__(f"{status}: {message}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ProviderError(code, "redirect_refused")


_OPENER = urllib.request.build_opener(_NoRedirect)


def request_json(method: str, url: str, payload: dict | None, headers: dict,
                  timeout: float, opener=None) -> dict:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    hdrs = {"Accept": "application/json", **headers}
    if payload is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    open_fn = opener or _OPENER.open
    secrets = header_secrets(hdrs)
    try:
        with open_fn(req, timeout=timeout) as resp:
            raw = resp.read()
    except ProviderError:
        raise
    except urllib.error.HTTPError as exc:
        body = exc.read()[:500].decode("utf-8", "replace")
        raise ProviderError(exc.code, redact(body, secrets)) from None
    except urllib.error.URLError as exc:
        unsent = isinstance(exc.reason, (ConnectionRefusedError, socket.gaierror))
        raise ProviderError("network", redact(str(exc.reason), secrets), unsent=unsent) from None
    try:
        parsed = json.loads(raw.decode("utf-8") or "{}")
    except json.JSONDecodeError as exc:
        raise ProviderError("bad_json", "provider returned non-json") from exc
    if not isinstance(parsed, dict):
        raise ProviderError("bad_json", "provider returned a non-object")
    return parsed
