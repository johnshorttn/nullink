"""nullwin1 noVNC: encrypted VNC password + RFB proxy.

The browser speaks RFB to this process over a Nullink-authenticated WebSocket.
This process speaks RFB 003.008 to UltraVNC and answers security type 2
(VNC password) itself. The browser is only offered security type 1 (None),
so the VNC password never leaves the server.

The password is AES-256-GCM under an HKDF subkey of the existing vault data
key, with an AAD that is not the vault-snippet AAD. No new systemd credential.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import select
import socket
import threading
import time
from pathlib import Path

RFB_VERSION = b"RFB 003.008\n"
DEFAULT_TARGET = "100.113.198.24:5900"
VNC_ID = "nullwin1"
VNC_AAD = b"nullink-vnc-v1:nullwin1"
VNC_HKDF_SALT = b"nullink-vnc-hkdf-salt-v1"
VNC_HKDF_INFO = b"nullink-vnc-cred-v1"
PUBLIC_ORIGINS = (
    "https://nullink.nullverse.cloud",
    "https://nullink.216.158.238.236.sslip.io",
)
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_FRAME = 8 * 1024 * 1024


class VncError(Exception):
    pass


class PasswordMissing(VncError):
    pass


class CryptoError(VncError):
    pass


class VncProtocolError(VncError):
    pass


class VncAuthFailed(VncError):
    pass


def nullwin1_target() -> tuple[str, int]:
    """Host and port of UltraVNC. NULLINK_VNC_NULLWIN1 overrides the default."""
    raw = os.environ.get("NULLINK_VNC_NULLWIN1", DEFAULT_TARGET).strip()
    if raw.count(":") != 1:
        raise VncError("bad_target")
    host, port_s = raw.split(":")
    if not host or not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", host):
        raise VncError("bad_target")
    try:
        port = int(port_s)
    except ValueError as exc:
        raise VncError("bad_target") from exc
    if port < 1 or port > 65535:
        raise VncError("bad_target")
    return host, port


def origin_allowed(origin: str | None, host: str | None, https: bool) -> bool:
    """True for the public Nullink origins or the request's own scheme+host."""
    if not origin:
        return False
    origin = str(origin).strip()
    if not origin or any(c in origin for c in "\r\n "):
        return False
    if origin in PUBLIC_ORIGINS:
        return True
    if not host:
        return False
    host = str(host).split(",")[0].strip()
    if not host or any(c in host for c in "\r\n "):
        return False
    scheme = "https" if https else "http"
    allowed = {f"{scheme}://{host}"}
    if scheme == "https" and host.endswith(":443"):
        allowed.add("https://" + host[:-4])
    if scheme == "http" and host.endswith(":80"):
        allowed.add("http://" + host[:-3])
    return origin in allowed


def _server():
    import server
    return server


def cred_path() -> Path:
    return _server().DATA / "vnc" / "nullwin1.json"


def _audit_path() -> Path:
    return _server().DATA / "vnc_audit.jsonl"


def audit(event: str, **fields) -> None:
    rec = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": event,
        "id": VNC_ID,
    }
    banned = {"password", "secret", "challenge", "response", "n", "c"}
    for key, value in fields.items():
        if key.lower() in banned:
            continue
        if isinstance(value, (int, float, bool)) or value is None:
            rec[key] = value
        else:
            rec[key] = "".join(ch for ch in str(value) if ch.isprintable())[:200]
    try:
        path = _audit_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    except OSError:
        pass


def vnc_subkey() -> bytes:
    """HKDF-SHA256 subkey of the server vault key. Distinct info and salt."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=VNC_HKDF_SALT,
        info=VNC_HKDF_INFO,
    ).derive(_server()._vault_key())


def normalize_password(password) -> str:
    if not isinstance(password, str) or not (1 <= len(password) <= 8):
        raise ValueError("invalid_password")
    try:
        raw = password.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid_password") from exc
    if any(b < 0x20 or b == 0x7F for b in raw):
        raise ValueError("invalid_password")
    return password


def _rev_bits(byte: int) -> int:
    return int(f"{byte:08b}"[::-1], 2)


def vnc_des_response(password: bytes, challenge: bytes) -> bytes:
    """RFB security type 2: bit-reversed 8-byte key, DES-ECB over 16 bytes.

    cryptography's TripleDES accepts an 8-byte key and encrypts as single DES.
    """
    if not isinstance(password, (bytes, bytearray)) or not isinstance(challenge, (bytes, bytearray)):
        raise VncProtocolError("bad auth input")
    if len(challenge) != 16:
        raise VncProtocolError("bad challenge")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    key = bytes(password[:8]).ljust(8, b"\x00")
    key = bytes(_rev_bits(b) for b in key)
    encryptor = Cipher(algorithms.TripleDES(key), modes.ECB()).encryptor()
    return encryptor.update(bytes(challenge)) + encryptor.finalize()


def pick_security_type(types: list[int]) -> int | None:
    """UltraVNC offers 17, 117, and 2. Always take standard VNC auth (2) when listed."""
    for item in types:
        if item == 2:
            return 2
    return None


def encrypt_password(password: str) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    password = normalize_password(password)
    nonce = secrets.token_bytes(12)
    ct = AESGCM(vnc_subkey()).encrypt(nonce, password.encode("utf-8"), VNC_AAD)
    return {
        "v": 1,
        "id": VNC_ID,
        "alg": "AES-256-GCM",
        "kdf": "hkdf-sha256",
        "n": base64.b64encode(nonce).decode("ascii"),
        "c": base64.b64encode(ct).decode("ascii"),
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def decrypt_password(blob: dict) -> str:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        nonce = base64.b64decode(blob["n"], validate=True)
        ct = base64.b64decode(blob["c"], validate=True)
        if blob.get("v") != 1 or blob.get("alg") != "AES-256-GCM" or len(nonce) != 12:
            raise ValueError("bad envelope")
        raw = AESGCM(vnc_subkey()).decrypt(nonce, ct, VNC_AAD)
        return normalize_password(raw.decode("utf-8"))
    except (InvalidTag, KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
        raise CryptoError("vnc credential failed authentication") from exc


def _atomic_write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass
    tmp = path.with_name(path.name + ".tmp." + secrets.token_hex(4))
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _read_blob() -> dict | None:
    path = cred_path()
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def status() -> dict:
    """Configured flag and timestamp only. Never the password or ciphertext."""
    out = {"id": VNC_ID, "title": "nullwin1 VNC", "configured": False, "updated_at": None}
    blob = _read_blob()
    if not blob or blob.get("v") != 1 or not blob.get("n") or not blob.get("c"):
        return out
    updated = blob.get("updated_at")
    out["configured"] = True
    out["updated_at"] = updated if isinstance(updated, str) else None
    return out


def save_password(password: str) -> dict:
    blob = encrypt_password(password)
    _atomic_write(cred_path(), blob)
    audit("password_saved")
    return status()


def clear_password() -> dict:
    try:
        cred_path().unlink()
    except FileNotFoundError:
        pass
    audit("password_cleared")
    return status()


def load_password() -> bytes:
    blob = _read_blob()
    if not blob:
        raise PasswordMissing()
    return decrypt_password(blob).encode("latin-1")


def ws_accept(key: str) -> str:
    digest = hashlib.sha1((key.strip() + _WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return bytes(buf)


def upstream_vnc_auth(sock: socket.socket, password: bytes) -> None:
    """Negotiate RFB 003.008 with UltraVNC and complete security type 2."""
    version = _read_exact(sock, 12)
    if version != RFB_VERSION:
        raise VncProtocolError("unexpected rfb version")
    sock.sendall(RFB_VERSION)
    count = _read_exact(sock, 1)[0]
    if count == 0:
        raise VncProtocolError("no security types")
    if count > 32:
        raise VncProtocolError("too many security types")
    types = list(_read_exact(sock, count))
    chosen = pick_security_type(types)
    if chosen is None:
        raise VncProtocolError("security type 2 not offered")
    sock.sendall(bytes((chosen,)))
    challenge = _read_exact(sock, 16)
    sock.sendall(vnc_des_response(password, challenge))
    result = _read_exact(sock, 4)
    if result != b"\x00\x00\x00\x00":
        raise VncAuthFailed("vnc auth failed")


def _drain_rfile(rfile, sock: socket.socket) -> bytes:
    """Bytes the HTTP stack already pulled off the socket, without blocking."""
    sock.settimeout(0)
    chunks: list[bytes] = []
    try:
        while True:
            try:
                chunk = rfile.read1(65536)
            except (BlockingIOError, TimeoutError, OSError):
                break
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        sock.settimeout(None)
    return b"".join(chunks)


class WebSocket:
    def __init__(self, sock: socket.socket, initial: bytes = b""):
        self.sock = sock
        self._buf = bytearray(initial)  # raw frame bytes still on the socket
        self._app = bytearray()  # decoded payload not yet consumed
        self._lock = threading.Lock()
        self.closed = False

    def _fill(self, n: int) -> None:
        while len(self._buf) < n:
            data = self.sock.recv(max(4096, n - len(self._buf)))
            if not data:
                raise ConnectionError("websocket closed")
            self._buf += data

    def _take(self, n: int) -> bytes:
        self._fill(n)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def read_data(self) -> bytes | None:
        """Next binary/text payload. Answers ping. None means the peer closed."""
        fragments = bytearray()
        started = False
        while True:
            hdr = self._take(2)
            b0, b1 = hdr[0], hdr[1]
            opcode = b0 & 0x0F
            fin = (b0 & 0x80) != 0
            length = b1 & 0x7F
            if length == 126:
                length = int.from_bytes(self._take(2), "big")
            elif length == 127:
                length = int.from_bytes(self._take(8), "big")
            if length > _MAX_FRAME or len(fragments) + length > _MAX_FRAME:
                raise VncProtocolError("frame too large")
            # Browser frames are masked. Unmasked client data is not a valid session.
            if not (b1 & 0x80):
                raise VncProtocolError("unmasked client frame")
            mask = self._take(4)
            payload = self._take(length) if length else b""
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                self.close()
                return None
            if opcode == 0x9:
                self._send(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x1, 0x2):
                fragments = bytearray(payload)
                started = True
            elif opcode == 0x0 and started:
                fragments += payload
            else:
                continue
            if fin and started:
                return bytes(fragments)

    def _send(self, opcode: int, payload: bytes) -> None:
        b0 = 0x80 | (opcode & 0x0F)
        n = len(payload)
        if n < 126:
            frame = bytes((b0, n)) + payload
        elif n < 65536:
            frame = bytes((b0, 126)) + n.to_bytes(2, "big") + payload
        else:
            frame = bytes((b0, 127)) + n.to_bytes(8, "big") + payload
        with self._lock:
            self.sock.sendall(frame)

    def send_binary(self, payload: bytes) -> None:
        self._send(0x2, payload)

    def send_ping(self) -> None:
        self._send(0x9, b"")

    def recv_exact(self, n: int) -> bytes:
        while len(self._app) < n:
            chunk = self.read_data()
            if chunk is None:
                raise ConnectionError("websocket closed")
            if chunk:
                self._app += chunk
        out = bytes(self._app[:n])
        del self._app[:n]
        return out

    def take_pending(self) -> bytes:
        """Decoded bytes already pulled off the socket but not yet consumed."""
        if not self._app:
            return b""
        out = bytes(self._app)
        self._app.clear()
        return out

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self._send(0x8, b"")
        except OSError:
            pass
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def _fail_result(ws: WebSocket, reason: str) -> None:
    msg = reason.encode("utf-8")[:180]
    ws.send_binary(b"\x00\x00\x00\x01" + len(msg).to_bytes(4, "big") + msg)


def _public_reason(exc: Exception) -> str:
    if isinstance(exc, VncAuthFailed):
        return "VNC authentication failed"
    if isinstance(exc, VncProtocolError):
        return "VNC handshake failed"
    if isinstance(exc, OSError):
        return "VNC host unreachable"
    return "VNC sign-in failed"


def _bridge(ws: WebSocket, upstream: socket.socket) -> None:
    stop = threading.Event()
    pending = ws.take_pending()
    if pending:
        upstream.sendall(pending)

    def client_to_server() -> None:
        try:
            while not stop.is_set():
                data = ws.read_data()
                if data is None:
                    break
                if data:
                    upstream.sendall(data)
        except Exception:
            pass
        finally:
            stop.set()
            try:
                upstream.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    thread = threading.Thread(target=client_to_server, name="vnc-c2s", daemon=True)
    thread.start()
    try:
        while not stop.is_set():
            readable, _, _ = select.select([upstream], [], [], 30)
            if stop.is_set():
                break
            if not readable:
                try:
                    ws.send_ping()
                except OSError:
                    break
                continue
            try:
                data = upstream.recv(65536)
            except OSError:
                break
            if not data:
                break
            ws.send_binary(data)
    finally:
        stop.set()
        try:
            upstream.close()
        except OSError:
            pass
        thread.join(timeout=2)


def proxy_session(sock: socket.socket, rfile, password: bytes) -> None:
    """After the HTTP 101, offer None to the browser and type 2 to UltraVNC."""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    initial = _drain_rfile(rfile, sock)
    ws = WebSocket(sock, initial)
    upstream: socket.socket | None = None
    try:
        sock.settimeout(20)
        ws.send_binary(RFB_VERSION)
        client_version = ws.recv_exact(12)
        if not client_version.startswith(b"RFB ") or not client_version.endswith(b"\n"):
            raise VncProtocolError("bad client version")
        # One security type: None. The browser never sees type 2 or the password.
        ws.send_binary(bytes((1, 1)))
        chosen = ws.recv_exact(1)
        if chosen != b"\x01":
            raise VncProtocolError("client rejected none")
        host, port = nullwin1_target()
        upstream = socket.create_connection((host, port), timeout=8)
        upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        upstream.settimeout(8)
        try:
            upstream_vnc_auth(upstream, password)
        except Exception as exc:
            audit("auth_fail", reason=type(exc).__name__)
            try:
                _fail_result(ws, _public_reason(exc))
            except Exception:
                pass
            return
        sock.settimeout(None)
        upstream.settimeout(None)
        ws.send_binary(b"\x00\x00\x00\x00")
        audit("connect_ok")
        _bridge(ws, upstream)
        upstream = None
    except Exception as exc:
        audit("proxy_end", reason=type(exc).__name__)
    finally:
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass
        ws.close()
