"""Block on inotify until messages.jsonl grows. No timed poll unless a cloud run is in flight."""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import select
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


def serve(relay, path: Path, on_reload=None) -> None:
    """Run until relay.stop. Message wakes are inotify. Async runs use poll_seconds."""
    path = Path(path)
    if not path.is_file():
        raise SystemExit(f"messages file not found: {path}")
    relay.bootstrap(path)
    watcher = Inotify(path)
    try:
        while not relay.stop:
            if getattr(relay, "reload_requested", False):
                relay.reload_requested = False
                if on_reload:
                    on_reload(relay)
            timeout = relay.cfg.poll_seconds if relay.has_async() else None
            try:
                ready, _, _ = select.select([watcher.fd], [], [], timeout)
            except InterruptedError:
                continue
            if relay.stop:
                break
            if ready:
                watcher.read()
                if relay.has_async():
                    relay.poll_async()
                relay.drain(path)
            elif relay.has_async():
                relay.poll_async()
    finally:
        watcher.close()
