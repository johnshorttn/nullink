"""Source-side redaction. Runs in the agent BEFORE an entry is hashed, signed or spooled,
so no secret ever reaches the spool, the wire, Postgres, archives or checkpoints.

Order (RA-1 section 6, adjusted by John's 7:05 PM ET decision to keep full messages/details):
  1. Drop values of keys that only ever hold secrets (password/token/key/cookie/env/signature/...).
  2. Optional allowlist (off by default): unknown detail keys dropped, names kept in details._dropped.
     Message text, prompts, replies and command output are kept in full.
  3. Scanner on every remaining string: known token shapes, key=value secrets,
     URL userinfo and sensitive query values, CLI flags, PEM blocks, JWTs, high-entropy strings.
  4. Replace, don't delete: "«redacted:<type>»" (or "«redacted:<type>:<hmac8>»" with a key),
     and record {"count", "fields", "types"} in the entry.
  5. Fail closed: on any error, details are dropped and the entry is flagged.
The collector runs scan_text() again on arrival and tags hits "secret-suspected".
"""
from __future__ import annotations

import hashlib
import hmac
import math
import re
from collections import Counter

# Keys whose VALUES are never stored, whatever the action (matched case-insensitively).
DROP_KEY_RE = re.compile(
    r"(?i)^(payload_b64|signature|sig|runenv|submitenv|env|environ|cookie|set-cookie|"
    r"authorization|auth_header|password|passwd|pwd|pass|secret|client_secret|token|access_token|"
    r"refresh_token|id_token|session_token|bearer|api_key|apikey|key|private_key|privkey|seed|otp|"
    r"totp|totp_code|pin|poll_token|recovery_code|recovery_codes|token_prefix|cmdline_env)$"
)
# Message bodies, prompts, replies and command output are KEPT IN FULL (John, 2026-12-09 7:05 PM ET:
# "The logs should be full messages / full details"); only the secrets inside them are replaced.
# Key names that look sensitive even as part of a longer name.
SENSITIVE_KEYNAME_RE = re.compile(
    r"(?i)(password|passwd|secret|api[_-]?key|private[_-]?key|authorization|cookie|bearer|"
    r"access[_-]?token|refresh[_-]?token|session[_-]?token|otp)"
)

_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("pem", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)")),
    ("jwt", re.compile(r"\beyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{8,}")),
    ("github", re.compile(r"\b(?:gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{40,})")),
    ("aws", re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b")),
    ("slack", re.compile(r"\bxox[abposr]-[0-9A-Za-z-]{10,}")),
    ("slack-webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+")),
    ("ai-key", re.compile(r"\b(?:sk-ant-[A-Za-z0-9_-]{16,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|xai-[A-Za-z0-9_-]{20,})")),
    ("google-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe", re.compile(r"\b[rs]k_(?:live|test)_[0-9A-Za-z]{16,}")),
    ("bearer", re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("url-userinfo", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")),
    ("query-secret", re.compile(
        r"(?i)([?&;](?:access_token|refresh_token|id_token|token|key|api_key|apikey|sig|signature|"
        r"password|passwd|secret|code|auth|session|sid|pin|otp)=)[^&#\s]+")),
    ("kv-secret", re.compile(
        r"(?i)\b([A-Z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|"
        r"credential)[A-Z0-9_.-]*\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&\"']+)")),
    ("cli-secret", re.compile(
        r"(?i)(\s--?(?:password|passwd|token|api-key|apikey|secret|auth|key|pass|otp)(?:\s+|=))(\S+)")),
    ("cli-p", re.compile(r"(\b(?:mysql|mariadb|mysqldump|mysqladmin)\b[^\n]*?\s-p)(\S+)")),  # mysql -pSECRET
]
_ENTROPY_CANDIDATE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u2028\u2029]")

MARK = "«redacted:{t}»"
MARK_H = "«redacted:{t}:{h}»"


def _entropy(s: str) -> float:
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _looks_random(tok: str) -> bool:
    if _HEX_RE.match(tok) or _UUID_RE.match(tok.strip("-")):
        return False  # hashes, commit ids, uuids are evidence, not secrets
    has_u = any(ch.isupper() for ch in tok)
    has_l = any(ch.islower() for ch in tok)
    has_d = any(ch.isdigit() for ch in tok)
    if not (has_u and has_l and has_d):
        return False
    return _entropy(tok) >= 4.0


class Redactor:
    def __init__(self, hmac_key: bytes | None = None, extra_secrets: list[str] | None = None,
                 max_str: int = 65536):
        self.hmac_key = hmac_key
        self.extra = [s for s in (extra_secrets or []) if s and len(s) >= 6]
        self.max_str = max_str

    def _mark(self, kind: str, value: str) -> str:
        if self.hmac_key:
            h = hmac.new(self.hmac_key, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:8]
            return MARK_H.format(t=kind, h=h)
        return MARK.format(t=kind)

    def scan_text(self, text: str) -> tuple[str, list[str]]:
        """Return (redacted_text, [types found])."""
        found: list[str] = []
        out = text
        for secret in self.extra:
            if secret in out:
                out = out.replace(secret, self._mark("known", secret))
                found.append("known")
        for kind, rx in _PATTERNS:
            def sub(m, kind=kind):
                found.append(kind)
                if kind in ("url-userinfo",):
                    return m.group(1) + self._mark(kind, m.group(0)) + "@"
                if kind in ("query-secret", "kv-secret", "cli-secret", "cli-p"):
                    return m.group(1) + self._mark(kind, m.group(m.lastindex))
                if kind == "bearer":
                    return m.group(1) + " " + self._mark(kind, m.group(0))
                return self._mark(kind, m.group(0))
            out = rx.sub(sub, out)

        def ent(m):
            tok = m.group(0)
            if "«redacted" in tok or not _looks_random(tok):
                return tok
            found.append("high-entropy")
            return self._mark("high-entropy", tok)
        out = _ENTROPY_CANDIDATE.sub(ent, out)
        return out, found

    def clean_text(self, text, limit: int | None = None) -> tuple[str, list[str]]:
        if text is None:
            return None, []
        s = _CTRL_RE.sub(" ", str(text))
        s, found = self.scan_text(s)
        lim = limit or self.max_str
        if len(s) > lim:
            s = s[: lim - 1] + "…"
        return s, found

    def redact_value(self, value, path: str, report: dict, depth: int = 0):
        if depth > 12:
            report["fields"].append(path)
            report["types"].append("too-deep")
            return "«redacted:too-deep»"
        if isinstance(value, str):
            s, found = self.clean_text(value)
            if found:
                report["fields"].append(path)
                report["types"].extend(found)
            return s
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, int):
            return value if abs(value) <= 2 ** 53 - 1 else str(value)
        if isinstance(value, float):
            # floats are not canonical; keep a stable string form
            return format(value, ".6g")
        if isinstance(value, dict):
            out = {}
            for k, v in value.items():
                k = str(k)[:64]
                sub = f"{path}.{k}"
                if DROP_KEY_RE.match(k) or SENSITIVE_KEYNAME_RE.search(k):
                    out[k] = self._mark("dropped-key", str(v)[:64]) if v not in (None, "") else v
                    report["fields"].append(sub)
                    report["types"].append("dropped-key")
                    continue
                out[k] = self.redact_value(v, sub, report, depth + 1)
            return out
        if isinstance(value, (list, tuple)):
            return [self.redact_value(v, f"{path}[{i}]", report, depth + 1) for i, v in enumerate(list(value)[:1000])]
        return self.clean_text(str(value))[0]

    def redact_details(self, details: dict | None, allow: set[str] | None) -> tuple[dict, dict]:
        """Allowlist then scan. Returns (details, report)."""
        report = {"count": 0, "fields": [], "types": []}
        details = dict(details or {})
        dropped = []
        if allow is not None:
            for k in list(details):
                if k not in allow:
                    dropped.append(str(k)[:64])
                    details.pop(k)
        cleaned = self.redact_value(details, "details", report)
        if dropped:
            names = []
            for n in sorted(dropped):
                n2, _ = self.clean_text(n, 64)
                names.append(n2)
            cleaned["_dropped"] = names
        report["count"] = len(report["fields"])
        report["types"] = sorted(set(report["types"]))
        return cleaned, report

    def digest(self, text: str, preview_chars: int = 0) -> dict:
        """Content summary for message bodies / prompts: length, keyed HMAC, optional
        short redacted preview. The body itself is never returned."""
        text = text or ""
        out = {"len": len(text)}
        if self.hmac_key:
            out["hmac"] = hmac.new(self.hmac_key, text.encode("utf-8", "replace"), hashlib.sha256).hexdigest()
        if preview_chars > 0:
            first = " ".join(text.split())[: preview_chars * 2]
            pv, found = self.clean_text(first, preview_chars)
            out["preview"] = pv
            if found:
                out["preview_redacted"] = sorted(set(found))
        return out


def merge_reports(*reports: dict) -> dict | None:
    fields, types = [], []
    for r in reports:
        if r:
            fields.extend(r.get("fields") or [])
            types.extend(r.get("types") or [])
    if not fields:
        return None
    return {"count": len(fields), "fields": sorted(set(fields))[:40], "types": sorted(set(types))}
