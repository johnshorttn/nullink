"""Client for nullink-jobq.service: signs events with the caller's own Ed25519 key."""
from __future__ import annotations

import json
import socket
import time
import uuid

from .identity import make_envelope

DEFAULT_SOCKET = "/run/nullink-jobq/jobq.sock"


class JobqError(Exception):
    def __init__(self, resp):
        super().__init__(f"{resp.get('error')}: {resp.get('message', '')}")
        self.resp = resp
        self.code = resp.get("error")


class Client:
    def __init__(self, socket_path=DEFAULT_SOCKET, principal=None, key=None, timeout=30.0):
        self.path = socket_path
        self.principal = principal
        self.key = key
        self.timeout = timeout

    def _connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.path)
        return s

    def request(self, obj):
        with self._connect() as s:
            s.sendall((json.dumps(obj, separators=(",", ":")) + "\n").encode())
            f = s.makefile("rb")
            line = f.readline(4 * 1024 * 1024)
        if not line:
            raise JobqError({"error": "no_reply"})
        return json.loads(line)

    def envelope(self, type_, payload):
        if self.key is None or not self.principal:
            raise JobqError({"error": "no_key", "message": "a principal id and its private key are required"})
        return make_envelope(self.key, self.principal, type_, payload, uuid.uuid4().hex, time.time(), uuid.uuid4().hex)

    def send(self, type_, payload=None, check=True):
        resp = self.request({"op": "event", "envelope": self.envelope(type_, payload or {})})
        if check and not resp.get("ok"):
            raise JobqError(resp)
        return resp.get("result") if check else resp

    def subscribe(self, on_message, stop=None):
        """Blocking: open a subscriber connection and call on_message(dict) for every pushed wake.
        Returns when the server closes the connection (caller reconnects with backoff)."""
        s = self._connect()
        try:
            s.sendall((json.dumps({"op": "subscribe", "envelope": self.envelope("inbox.subscribe", {})}) + "\n").encode())
            f = s.makefile("rb")
            first = f.readline(65536)
            resp = json.loads(first or b"{}")
            if not resp.get("ok"):
                raise JobqError(resp or {"error": "no_reply"})
            s.settimeout(None)
            while stop is None or not stop.is_set():
                line = f.readline(65536)
                if not line:
                    return
                try:
                    on_message(json.loads(line))
                except Exception:
                    pass
        finally:
            try:
                s.close()
            except OSError:
                pass
