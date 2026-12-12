"""Loopback HTTP API. Every route except GET /health requires the gate secret.

The process refuses to bind anything but a loopback address. Nullink's gate
is the only way off the machine.
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from nullchat_hub.db import public_message
from nullchat_hub.hub import Hub, HubError

_ROOM = re.compile(r"^/api/v1/rooms/(room_[0-9a-f]{16})(?:/(messages|stream|cost|pause|stop|resume))?$")
_RECONCILE = re.compile(r"^/api/v1/reservations/([1-9][0-9]{0,17})/reconcile$")
_MAX_BODY = 64 * 1024


def _header_map(headers) -> dict:
    return {str(key).lower(): value for key, value in headers.items()}


def make_handler(hub: Hub):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _send(self, code: int, body: bytes, content_type: str, extra=None) -> None:
            self.close_connection = True
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for key, value in extra or []:
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj) -> None:
            self._send(code, json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8")

        def _who(self):
            who = hub.identify(_header_map(self.headers))
            if not who:
                self._json(401, {"error": "unauthorized"})
                return None
            return who

        def _body(self) -> dict | None:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self._json(400, {"error": "bad_request"})
                return None
            if length < 0 or length > _MAX_BODY:
                self._json(413, {"error": "too_large"})
                return None
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._json(400, {"error": "bad_json"})
                return None
            if not isinstance(data, dict):
                self._json(400, {"error": "bad_json"})
                return None
            return data

        def _guard(self, fn):
            try:
                return fn()
            except HubError as exc:
                self._json(exc.status, {"error": exc.code})
                return None

        def do_GET(self) -> None:
            path, query = _split(self.path)
            if path == "/health":
                self._json(200, {"ok": True, "service": "nullchat-hub"})
                return
            if not self._who():
                return
            if path == "/api/v1/roster":
                self._json(200, {"bots": _roster(hub)})
                return
            if path == "/api/v1/cost":
                self._json(200, hub.cost())
                return
            if path == "/api/v1/rooms":
                self._json(200, {"rooms": hub.list_rooms()})
                return
            match = _ROOM.match(path)
            if not match:
                self._json(404, {"error": "not_found"})
                return
            room_id, action = match.group(1), match.group(2)
            if action is None:
                result = self._guard(lambda: hub.get_room(room_id))
                if result is not None:
                    self._json(200, result)
                return
            if action == "cost":
                result = self._guard(lambda: hub.cost(room_id))
                if result is not None:
                    self._json(200, result)
                return
            if action == "messages":
                after, limit = _paging(query)
                if after is None:
                    self._json(400, {"error": "bad_request"})
                    return
                result = self._guard(lambda: hub.list_messages(room_id, after, limit))
                if result is not None:
                    self._json(200, result)
                return
            if action == "stream":
                after = _int_arg(query, "after", 0)
                header_after = self.headers.get("Last-Event-ID")
                if header_after:
                    try:
                        after = int(header_after)
                    except ValueError:
                        self._json(400, {"error": "bad_request"})
                        return
                if after is None or after < 0:
                    self._json(400, {"error": "bad_request"})
                    return
                try:
                    hub.get_room(room_id)
                except HubError as exc:
                    self._json(exc.status, {"error": exc.code})
                    return
                self._stream(room_id, after)
                return
            self._json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            path, _query = _split(self.path)
            if path == "/api/v1/slack/reply":
                return self._slack_reply()
            if not self._who():
                return
            who = hub.identify(_header_map(self.headers))
            body = self._body()
            if body is None:
                return
            if path == "/api/v1/rooms":
                result = self._guard(lambda: hub.create_room(body))
                if result is not None:
                    self._json(201, result)
                return
            match = _ROOM.match(path)
            if match and match.group(2) in ("pause", "stop", "resume"):
                status = {"pause": "paused", "stop": "stopped", "resume": "active"}[match.group(2)]
                result = self._guard(lambda: hub.set_control(match.group(1), status))
                if result is not None:
                    self._json(200, result)
                return
            if match and match.group(2) == "messages":
                merged = _idempotency(body, self.headers.get("Idempotency-Key"))
                if merged is None:
                    self._json(400, {"error": "bad_idempotency_key"})
                    return
                outcome = self._guard(lambda: hub.post_message(match.group(1), merged, via=who["user"]))
                if outcome is not None:
                    code, payload = outcome
                    self._json(code, payload)
                return
            recon = _RECONCILE.match(path)
            if recon:
                result = self._guard(lambda: hub.reconcile(int(recon.group(1)), body))
                if result is not None:
                    self._json(200, result)
                return
            self._json(404, {"error": "not_found"})

        def _slack_reply(self) -> None:
            """Loopback hook for the Slack events router. Signed; not the Nullink gate."""
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self._json(400, {"error": "bad_request"})
                return
            if length < 0 or length > _MAX_BODY:
                self._json(413, {"error": "too_large"})
                return
            raw = self.rfile.read(length) if length else b""
            from nullchat_hub.slack_api import read_hook_secret, verify_hook
            secret = read_hook_secret(hub.settings.slack_hook_secret_file)
            if not verify_hook(
                secret,
                self.headers.get("X-Nullchat-Slack-Timestamp") or "",
                raw,
                self.headers.get("X-Nullchat-Slack-Signature") or "",
            ):
                self._json(401, {"error": "bad_signature"})
                return
            try:
                data = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._json(400, {"error": "bad_json"})
                return
            if not isinstance(data, dict):
                self._json(400, {"error": "bad_json"})
                return
            result = self._guard(lambda: hub.ingest_slack_reply(
                bot_id=str(data.get("bot_id") or ""),
                channel=str(data.get("channel") or ""),
                thread_ts=str(data.get("thread_ts") or ""),
                ts=str(data.get("ts") or ""),
                text=str(data.get("text") or ""),
            ))
            if result is not None:
                self._json(200, result)

        def do_PATCH(self) -> None:
            path, _query = _split(self.path)
            if not self._who():
                return
            body = self._body()
            if body is None:
                return
            match = _ROOM.match(path)
            if not match or match.group(2) is not None:
                self._json(404, {"error": "not_found"})
                return
            result = self._guard(lambda: hub.update_room(match.group(1), body))
            if result is not None:
                self._json(200, result)

        def _stream(self, room_id: str, after: int) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self.close_connection = True
            cursor = after
            deadline = time.monotonic() + 30 * 60
            try:
                while not hub.shutting_down and time.monotonic() < deadline:
                    rows = hub.store.wait_for_messages(room_id, cursor, 15)
                    if hub.shutting_down:
                        break
                    if not rows:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                        continue
                    for row in rows:
                        cursor = row["id"]
                        payload = json.dumps(public_message(row), ensure_ascii=False).encode("utf-8")
                        self.wfile.write(f"id: {cursor}\nevent: message\ndata: ".encode("utf-8") + payload + b"\n\n")
                        self.wfile.flush()
                self.wfile.write(b"event: bye\ndata: {}\n\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

        def do_PUT(self) -> None:
            self._json(405, {"error": "method_not_allowed"})

        def do_DELETE(self) -> None:
            self._json(405, {"error": "method_not_allowed"})

    return Handler


def _split(url: str) -> tuple[str, dict]:
    parsed = urllib.parse.urlsplit(url)
    return parsed.path, urllib.parse.parse_qs(parsed.query)


def _int_arg(query: dict, name: str, default: int) -> int | None:
    raw = query.get(name)
    if not raw:
        return default
    try:
        return int(raw[0])
    except ValueError:
        return None


def _paging(query: dict) -> tuple[int | None, int]:
    after = _int_arg(query, "after", 0)
    limit = _int_arg(query, "limit", 100)
    if after is None or limit is None:
        return None, 100
    return after, limit


def _idempotency(body: dict, header: str | None) -> dict | None:
    header = header.strip() if isinstance(header, str) else None
    if header == "":
        return None
    current = body.get("idempotency_key")
    if header and current and str(current).strip() != header:
        return None
    if header and not current:
        body = dict(body)
        body["idempotency_key"] = header
    return body


def _roster(hub: Hub) -> list[dict]:
    bots = []
    for bot in hub.settings.bots:
        bots.append({
            "id": bot.id,
            "name": bot.name,
            "kind": bot.kind,
            "provider": bot.provider,
            "model": bot.model,
            "aliases": list(bot.aliases),
            "persona": bot.persona,
            "turns_per_hour": bot.turns_per_hour,
            "max_output_tokens": bot.max_output_tokens,
        })
    return bots


def bind(hub: Hub, host: str, port: int) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise SystemExit("the nullchat hub listens on loopback only; expose it through the Nullink gate")
    hub.shutting_down = False
    httpd = ThreadingHTTPServer((host, port), make_handler(hub))
    httpd.daemon_threads = True
    return httpd


def serve_forever(hub: Hub, host: str, port: int) -> None:
    httpd = bind(hub, host, port)
    try:
        httpd.serve_forever()
    finally:
        hub.shutting_down = True
        hub.shutdown()
        httpd.server_close()
