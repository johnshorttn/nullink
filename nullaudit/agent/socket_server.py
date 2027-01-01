"""Producer intake on Linux: a Unix domain socket. One JSON object per line in, one JSON reply out.

The peer's UID comes from SO_PEERCRED (kernel-provided, not the producer's claim) and is
recorded as details.uid. It also decides which identity claims are believed: session and token claims
only from the agent's `trusted_producers`, OS identities only from the UID itself. Producers can submit but
cannot read or write the spool.
"""
from __future__ import annotations

import json
import os
import socket
import socketserver
import struct
import threading

MAX_LINE = 64 * 1024


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        uid = -1  # unknown peer: never None, which means "the agent itself" and is trusted
        try:
            creds = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", creds)
        except (OSError, AttributeError):
            pass
        for _ in range(1000):
            line = self.rfile.readline(MAX_LINE + 1)
            if not line:
                return
            if len(line) > MAX_LINE:
                self.wfile.write(b'{"ok":false,"error":"too_large"}\n')
                return
            try:
                ev = json.loads(line)
                if not isinstance(ev, dict):
                    raise ValueError
                res = self.server.agent.submit(ev, submitter_uid=uid)
                reply = {"ok": res is not None, **(res or {"error": "spool_pressure"})}
            except ValueError:
                reply = {"ok": False, "error": "bad_json"}
            except Exception as exc:
                reply = {"ok": False, "error": type(exc).__name__}
            self.wfile.write((json.dumps(reply) + "\n").encode())


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def serve(agent, path: str, mode: int = 0o660) -> _Server:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    srv = _Server(path, _Handler)
    srv.agent = agent
    os.chmod(path, mode)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
