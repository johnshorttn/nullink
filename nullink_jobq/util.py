import hashlib
import json
import re
import time


def canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha(data) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


class Clock:
    def now(self) -> float:
        return time.time()


class FakeClock(Clock):
    def __init__(self, t=1_800_000_000.0):
        self.t = float(t)

    def now(self) -> float:
        return self.t

    def advance(self, secs: float) -> float:
        self.t += secs
        return self.t


# Best-effort secret screen for free-text fields. It is a guard rail, not a guarantee:
# the real defence is that the queue stores hashes and opaque refs, never prompts or logs.
_SECRET_PATTERNS = [re.compile(p) for p in (
    r"nlk_[A-Za-z0-9]{8,}",
    r"sk-[A-Za-z0-9_-]{16,}",
    r"gh[pousr]_[A-Za-z0-9]{20,}",
    r"xox[abpr]-[A-Za-z0-9-]{10,}",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"(?i)\b(password|passwd|secret|api[_-]?key|bearer)\b\s*[:=]\s*\S+",
    r"\b[A-Fa-f0-9]{48,}\b",
)]


def looks_secret(s: str) -> bool:
    return any(p.search(s) for p in _SECRET_PATTERNS)


_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean_text(value, field, maxlen):
    from .errors import ValidationError
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    if len(value) > maxlen:
        raise ValidationError(f"{field} longer than {maxlen}")
    if _CTRL.search(value):
        raise ValidationError(f"{field} has control characters")
    if looks_secret(value):
        raise ValidationError(f"{field} looks like it contains a secret")
    return value
