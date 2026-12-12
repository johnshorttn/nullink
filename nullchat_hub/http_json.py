"""JSON over HTTPS for provider APIs. Redirects are refused so a key cannot follow one."""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from nullchat_hub.secrets import header_secrets, redact


class ProviderError(Exception):
    def __init__(self, status, message: str):
        self.status = status
        super().__init__(f"{status}: {message}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ProviderError(code, "redirect_refused")


_OPENER = urllib.request.build_opener(_NoRedirect)


def request_json(method: str, url: str, payload: dict | None, headers: dict,
                  timeout: float, opener=None, redact_with=None) -> dict:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    hdrs = {"Accept": "application/json", "User-Agent": "nullchat-hub/0.1", **headers}
    if payload is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    open_fn = opener or _OPENER.open
    secrets = list(header_secrets(hdrs))
    if redact_with is not None:
        secrets.extend(redact_with)
    try:
        with open_fn(req, timeout=timeout) as resp:
            raw = resp.read()
    except ProviderError:
        raise
    except urllib.error.HTTPError as exc:
        body = exc.read()[:500].decode("utf-8", "replace")
        raise ProviderError(exc.code, redact(body, secrets)) from None
    except urllib.error.URLError as exc:
        raise ProviderError("network", redact(str(exc.reason), secrets)) from None
    try:
        parsed = json.loads(raw.decode("utf-8") or "{}")
    except json.JSONDecodeError as exc:
        raise ProviderError("bad_json", "provider returned non-json") from exc
    if not isinstance(parsed, dict):
        raise ProviderError("bad_json", "provider returned a non-object")
    return parsed
