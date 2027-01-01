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
import urllib.parse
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
    ("query-secret", re.compile(r"([?&;#])([^=&#;\s]+)=([^&#;\s]*)")),  # key NAME decides, see secret_param_name()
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


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def clean_chars(text: str) -> str:
    """Control characters (Postgres jsonb refuses NUL) and lone surrogates (not encodable as UTF-8) removed."""
    return _SURROGATE_RE.sub("\ufffd", _CTRL_RE.sub(" ", text))


# Compound key names: share_token, botToken, key_passphrase, aws_credentials, token_value ...
_SECRET_WORDS = ("token", "passphrase", "credential", "credentials")
_KEY_VALUE_SUFFIX = {"value", "raw", "plain", "text", "str", "hex", "b", "base"}  # digits are split off: b64, base64
_SAFE_KEYS = {"elevatedtoken"}  # Windows logon events: a yes/no flag


def _only_counts(value) -> bool:
    """True when value holds nothing but numbers (token usage), not secret text."""
    if isinstance(value, dict):
        return all(_only_counts(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return all(_only_counts(v) for v in value)
    return value is None or isinstance(value, (int, float)) or bool(re.fullmatch(r"[\d.,]{0,15}", str(value)))


def secret_key_name(name: str, value) -> bool:
    """True when a details key is a compound name ENDING in a secret word and value could be that secret.
    token_id, tokens_in, tokens_out, token_count end in something else and stay readable."""
    if value is None or value == "" or isinstance(value, (bool, int, float)):
        return False
    spaced = re.sub(r"([a-z0-9])([A-Z])|([A-Z])(?=[A-Z][a-z])", lambda m: f"{m[1]}_{m[2]}" if m[1] else f"{m[3]}_", name)
    segs = [s for s in re.split(r"[^a-z]+", spaced.lower()) if s]
    while len(segs) > 1 and segs[-1] in _KEY_VALUE_SUFFIX:
        segs.pop()
    if not segs or "".join(segs) in _SAFE_KEYS:
        return False
    if segs[-1].endswith("tokens"):
        return not _only_counts(value)
    return segs[-1].endswith(_SECRET_WORDS)


# ---- URL query / path redaction (John, 2026-12-09 8:41 PM ET: "strip the tokens and record the whole query") ----
# The whole query string is kept. Only (a) values of parameters whose NAME looks secret and (b) values
# matching a secret pattern are replaced. Names are matched case-insensitively after URL-decoding.
_QK_SUB = ("token", "key", "passw", "pwd", "secret", "auth", "credential", "bearer", "jwt", "cookie",
           "signature", "session")
_QK_SEG = {"code", "sig", "sid", "otp", "pin", "hmac", "pass"}
_PATH_SECRET_AFTER = {"token", "tokens", "key", "keys", "secret", "secrets", "reset", "redeem", "invite",
                      "magic", "verify", "activate", "unsubscribe", "apikey", "password", "pass"}
URL_MARK = "«redacted»"


def secret_param_name(name: str) -> bool:
    """True when a query/matrix/fragment parameter NAME looks like it carries a secret."""
    n = urllib.parse.unquote_plus(urllib.parse.unquote_plus(name or ""))
    low = n.lower().replace("author", "")  # "author=" is not "auth"
    if any(x in low for x in _QK_SUB):
        return True
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", n).lower()
    return any(seg in _QK_SEG for seg in re.split(r"[^a-z0-9]+", spaced))


def _requote(text: str) -> str:
    q = urllib.parse.quote(text, safe="/:@,~!$'()*+=-._")
    return q.replace("%C2%AB", "«").replace("%C2%BB", "»")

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


_SSH_FP_PREFIX = re.compile(r"(?:RSA|ECDSA|ED25519|DSA|ECDSA-SK|ED25519-SK)(?:-CERT)? SHA256:$")
_SSH_FP_BODY = re.compile(r"[A-Za-z0-9+/]{43}")


def _is_ssh_fingerprint(text: str, start: int, tok: str) -> bool:
    """True for the 43-char base64 body of an OpenSSH public-key fingerprint, e.g. 'ED25519 SHA256:<43>'.
    Fingerprints identify a public key (used to tell bot logins apart) and are safe to keep."""
    return bool(_SSH_FP_BODY.fullmatch(tok)) and bool(_SSH_FP_PREFIX.search(text[max(0, start - 24):start]))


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
                if kind == "query-secret":
                    if not secret_param_name(m.group(2)) or not m.group(3) or m.group(3).startswith("«redacted"):
                        found.pop()
                        return m.group(0)
                    return f"{m.group(1)}{m.group(2)}={self._mark(kind, m.group(3))}"
                if kind in ("kv-secret", "cli-secret", "cli-p"):
                    if m.group(m.lastindex).startswith("«redacted"):
                        found.pop()
                        return m.group(0)  # already replaced by an earlier rule
                    return m.group(1) + self._mark(kind, m.group(m.lastindex))
                if kind == "bearer":
                    return m.group(1) + " " + self._mark(kind, m.group(0))
                return self._mark(kind, m.group(0))
            out = rx.sub(sub, out)

        def ent(m):
            tok = m.group(0)
            if "«redacted" in tok or not _looks_random(tok):
                return tok
            if _is_ssh_fingerprint(out, m.start(), tok):
                return tok  # public key fingerprint (sshd "Accepted publickey ... ED25519 SHA256:..."), not a secret
            found.append("high-entropy")
            return self._mark("high-entropy", tok)
        out = _ENTROPY_CANDIDATE.sub(ent, out)
        return out, found

    # ---- URLs ----
    def _clean_pairs(self, text: str, found: list[str], seps: str = "&") -> str:
        """Redact one query/fragment/matrix parameter list, keeping every parameter. Queries split on '&' ONLY:
        a ';' inside a secret value (e.g. `auth=x; DROP TABLE`) belongs to that value and is removed with it,
        so nothing after a secret key can leak. (Legacy ';'-separated queries are over-redacted, never under.)"""
        out = []
        for part in re.split(f"([{re.escape(seps)}])", text):
            if len(part) == 1 and part in seps:
                out.append(part)
                continue
            if "=" in part:
                k, v = part.split("=", 1)
                if v and not v.startswith("«redacted") and secret_param_name(k):
                    found.append("query-secret")
                    out.append(f"{k}={URL_MARK}")
                    continue
                out.append(f"{self._clean_piece(k, found)}={self._clean_piece(v, found)}")
            else:
                out.append(self._clean_piece(part, found))
        return "".join(out)

    def _clean_piece(self, piece: str, found: list[str]) -> str:
        """Scan one URL component in raw AND URL-decoded form."""
        if not piece or piece.startswith("«redacted"):
            return piece
        raw, f1 = self.scan_text(piece)
        if f1:
            found.extend(f1)
            return raw
        dec = urllib.parse.unquote_plus(urllib.parse.unquote(piece))
        if dec != piece:
            d2, f2 = self.scan_text(dec)
            if f2:
                found.extend(f2)
                return _requote(d2)
        return piece

    def clean_url(self, url: str) -> tuple[str, list[str]]:
        """Keep the whole URL (path + full query string); remove only secrets. Handles
        user:pass@ userinfo, matrix params, URL-encoded names/values, fragments, and
        secret-looking path segments (…/token/<value>, JWTs, key shapes, random strings)."""
        found: list[str] = []
        if not url:
            return url, found
        s = clean_chars(str(url))
        frag = query = None
        if "#" in s:
            s, frag = s.split("#", 1)
        if "?" in s:
            s, query = s.split("?", 1)
        head = ""
        m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*://[^/]*)(.*)$", s, re.S)
        if m:
            head, s = m.group(1), m.group(2)
            head, f = self.scan_text(head)  # user:password@host
            found.extend(f)
        segs, prev = [], ""
        for seg in s.split("/"):
            name, _, matrix = seg.partition(";")
            if prev in _PATH_SECRET_AFTER and len(name) >= 8 and not name.startswith("«redacted"):
                found.append("path-secret")
                name = URL_MARK
            else:
                name = self._clean_piece(name, found)
            if matrix:
                name += ";" + self._clean_pairs(matrix, found, ";")
            segs.append(name)
            prev = urllib.parse.unquote(seg).lower()
        out = head + "/".join(segs)
        if query is not None:
            out += "?" + self._clean_pairs(query, found)
        if frag is not None:
            out += "#" + (self._clean_pairs(frag, found) if "=" in frag else self._clean_piece(frag, found))
        return out, found

    def clean_text(self, text, limit: int | None = None) -> tuple[str, list[str]]:
        if text is None:
            return None, []
        s = clean_chars(str(text))
        s, found = self.scan_text(s)
        lim = limit or self.max_str
        if len(s) > lim:
            s = s[: lim - 1] + "…"
        return s, found

    @staticmethod
    def _free_key(key: str, taken: dict) -> str:
        """Two keys that clean to the same name keep both values: the later one becomes name~2, name~3 ..."""
        out, n = key, 1
        while out in taken:
            n += 1
            out = f"{key[:58]}~{n}"
        return out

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
                name = clean_chars(str(k))
                k, found = self.scan_text(name)
                k = self._free_key(k[:64], out)
                sub = f"{path}.{k}"
                if found:
                    report["fields"].append(sub)
                    report["types"].extend(found)
                if DROP_KEY_RE.match(name) or SENSITIVE_KEYNAME_RE.search(name) or secret_key_name(name, v):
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


_DEFAULT = Redactor()


def sanitize_url(url: str) -> str:
    """Module-level helper: whole URL kept, tokens and other secrets removed."""
    return _DEFAULT.clean_url(url)[0]
