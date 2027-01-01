"""Block on inotify until messages.jsonl grows. No timed poll unless a cloud run is in flight."""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import select
import signal
import struct
from pathlib import Path

# Linux inotify. The fd blocks inside select(); the kernel wakes us on append.
_IN_CLOEXEC = 0x80000
_INTERESTING = (
    0x00000002  # IN_MODIFY
    | 0x00000008  # IN_CLOSE_WRITE
    | 0x00000080  # IN_MOVED_TO
    | 0x00000100  # IN_CREATE
    | 0x00000200  # IN_DELETE
    | 0x00000400  # IN_DELETE_SELF
    | 0x00000800  # IN_MOVE_SELF
)
_IN_IGNORED = 0x00008000
_EVENT = struct.Struct("iIII")


class Inotify:
    def __init__(self, path: Path):
        self.path = Path(path)
        libc_name = ctypes.util.find_library("c") or "c"
        self._libc = ctypes.CDLL(libc_name, use_errno=True)
        self._libc.inotify_init1.argtypes = [ctypes.c_int]
        self._libc.inotify_init1.restype = ctypes.c_int
        self._libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self._libc.inotify_add_watch.restype = ctypes.c_int
        fd = self._libc.inotify_init1(_IN_CLOEXEC)
        if fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, "inotify_init1")
        self.fd = fd
        self._buf = b""
        self._add()

    def _add(self) -> None:
        directory = str(self.path.parent).encode()
        wd = self._libc.inotify_add_watch(self.fd, directory, _INTERESTING)
        if wd < 0:
            err = ctypes.get_errno()
            raise OSError(err, f"inotify_add_watch {self.path.parent}")

    def read(self) -> bool:
        """Return True when the messages file itself changed."""
        try:
            self._buf += os.read(self.fd, 8192)
        except InterruptedError:
            return False
        changed = False
        ignored = False
        pos = 0
        name = self.path.name.encode()
        while pos + _EVENT.size <= len(self._buf):
            _wd, mask, _cookie, length = _EVENT.unpack_from(self._buf, pos)
            if pos + _EVENT.size + length > len(self._buf):
                break
            label = self._buf[pos + _EVENT.size:pos + _EVENT.size + length].split(b"\x00", 1)[0]
            pos += _EVENT.size + length
            if mask & _IN_IGNORED:
                ignored = True
            if label == name and mask & _INTERESTING:
                changed = True
        self._buf = self._buf[pos:]
        if ignored:
            self._add()
        return changed

    def close(self) -> None:
        os.close(self.fd)


class SignalWake:
    """A pipe that becomes readable when a signal arrives.

    The handlers only set flags, and Python resumes select() after they return (PEP 475), so without
    this an idle relay would not notice SIGTERM or SIGHUP until the next file event.
    """

    def __init__(self):
        self.fd, self._write = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            self._previous = signal.set_wakeup_fd(self._write, warn_on_full_buffer=False)
            self._installed = True
        except ValueError:  # not the main thread, which is the only one that gets signals
            self._installed = False

    def drain(self) -> None:
        try:
            while os.read(self.fd, 512):
                pass
        except BlockingIOError:
            pass

    def close(self) -> None:
        if self._installed:
            signal.set_wakeup_fd(self._previous)
        os.close(self.fd)
        os.close(self._write)


def serve(relay, path: Path, on_reload=None) -> None:
    """Run until relay.stop. Message wakes are inotify. Async runs use poll_seconds."""
    path = Path(path)
    if not path.is_file():
        raise SystemExit(f"messages file not found: {path}")
    relay.bootstrap(path)
    watcher = Inotify(path)
    wake = SignalWake()
    try:
        while not relay.stop:
            if getattr(relay, "reload_requested", False):
                relay.reload_requested = False
                if on_reload:
                    on_reload(relay)
            timeout = relay.cfg.poll_seconds if relay.has_async() else None
            ready, _, _ = select.select([watcher.fd, wake.fd], [], [], timeout)
            if wake.fd in ready:
                wake.drain()
            if relay.stop:
                break
            if watcher.fd in ready:
                watcher.read()
                if relay.has_async():
                    relay.poll_async()
                relay.drain(path)
            elif not ready and relay.has_async():
                relay.poll_async()
    finally:
        wake.close()
        watcher.close()
