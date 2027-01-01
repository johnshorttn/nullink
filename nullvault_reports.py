"""NullVault 0.10 Reports (John 2026-11-30 12:29-12:33 AM ET: "The reports needs a spot on nullvault with a way to
delete with confirmation"; picked "NullVault front end for the portal reports", "Keep reports viewable on the web
too", "Include bot work reports and private Pages too").

Sources (one list, newest first):
  portal  *.html in PORTAL_REPORTS_DIR (/srv/nullverse-reports; Caddy forward_auths /reports/* to Nullink, and
          share_links._owner_report serves the file from this folder; listed on /projects via /api/portal/reports)
  bot     bot work reports (ANVIL-/SPARK-REPORT and similar), added with `nullvault.py report-add --kind bot`
  page    static HTML snapshots of private Pages, added with `nullvault.py report-add --kind page`
Bot and page reports live in DATA/reports/items (Nullink-owned). Reports are not secrets and are NOT end-to-end
encrypted (same as the portal reports today); nothing here touches vault entries, keys or the E2E blobs.

Delete never destroys: it moves the report (file + metadata) to DATA/reports/trash/<trash_id>/, outside the folder
Nullink serves at /reports/, so a deleted portal report 404s there at once (share links to it too). Restore moves it back.
The delete must name the report: the request carries the title John confirmed, and a mismatch is refused.

Routes
  phone (device token for reads; delete/restore are K_dev-signed, purpose "report" = one fingerprint each):
    GET  /api/vault/reports                -> {reports:[...], trash:[...], portal_writable}
    GET  /api/vault/reports/content?id=..  -> {id, title, kind, content_type, text}
    POST /api/vault/reports/act            envelope payload.report = {op: delete|restore, id|trash_id, title}
  web (owner cookie session, not guest; POSTs need an allowed Origin and no Authorization header):
    GET  /api/reports, GET /api/reports/view?id=.. (sandboxed), POST /api/reports/delete {id,title},
    POST /api/reports/restore {trash_id}, POST /api/reports/upload {kind,title,filename,content,source}

0.14 tags + batch delete (John 2026-11-30 1:45 PM ET: "On reports, add tags for view only, also add batch delete where
I can tick a checkbox and delete with 1 auth").
  Tags are for viewing and filtering only; they never gate access. Every report carries
    auto_tags  derived on each listing, never stored. Built in (John 1:46 PM ET: "View only means to only show those
               reports from tags, such as bots or server"): "bots" (bot work reports, and any report whose title/file
               says work report or NAME-REPORT), "server" (watchdog / health / ops / status / uptime / incident ...
               words in the title, file name or source). Also "portal" | "page" (the source), "bot:<name>" from a bot
               report's file name or added_by (ANVIL-REPORT-x.md -> bot:anvil), "guild:<name>" when the source names
               a guild (guild:x, guild/x, guilds/x, guild=x).
  Picking tags in the list shows only the reports that carry them (any of the picked tags); nothing is hidden or
  locked server-side.
    user_tags  John's own, kept in the sidecar DATA/reports/tags.json ({"version":1,"tags":{report_id:[...]}}),
               written atomically; report files and their metadata are never rewritten. A delete carries the report's
               user tags into the trash meta and a restore puts them back.
    tags       auto_tags + user_tags, de-duplicated (what the chips and the filter use).
  Set or clear user tags (the whole list; [] clears):
    phone  POST /api/vault/reports/tags {id, tags:[...]}  device token, like the non-secret layout sync (no fingerprint)
    web    POST /api/reports/tags {id, tags:[...]}         owner session + Origin, like the other web POSTs
  Batch delete: ONE authorised request carries the whole list, and every item goes through the same delete() as a
  single delete (named: each item carries its confirmed title; to the restorable trash). At most BATCH_MAX items.
    phone  POST /api/vault/reports/act  payload.report = {op: "delete_batch", items: [{id, title}, ...]}; the same
           K_dev-signed purpose "report" envelope as one delete, so one fingerprint covers the batch and its nonce is
           spent once (a replay is refused).
    web    POST /api/reports/delete-batch {items: [{id, title}, ...]}
    -> {ok, deleted, failed, results: [{id, ok, trash_id | error}, ...]} (ok = nothing failed; partial results kept)
"""
from __future__ import annotations

import hashlib
import html as _html
import json
import os
import re
import secrets
import shutil
import threading
import time
import urllib.parse
from pathlib import Path

nv = None
server = None

KINDS = ("portal", "bot", "page")
ADDABLE = ("bot", "page")
MAX_BYTES = 2 * 1024 * 1024
MAX_TITLE = 200
MAX_SOURCE = 300
PORTAL_NAME = re.compile(r"^[A-Za-z0-9._-]{1,120}\.html$")
ID_RE = re.compile(r"^(?:portal\.[A-Za-z0-9._-]{1,120}\.html|(?:bot|page)\.[0-9a-f]{12})$")
TRASH_RE = re.compile(r"^t[0-9a-f]{16}$")
BATCH_MAX = 50
TAG_MAX = 10           # user tags per report
TAG_LEN = 24
USER_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9 ._-]{0,23}$")  # no ":" so a user tag never looks like an auto tag
_BOT_NAME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9]{1,23})[-_ ](?:[A-Za-z0-9]+[-_ ])?REPORT", re.I)
_GUILD_RE = re.compile(r"(?:^|[^A-Za-z0-9])guilds?[:/=]([A-Za-z0-9][A-Za-z0-9_-]{0,31})", re.I)
_BY_SKIP = {"", "cli", "owner", "test", "t"}
BUILTIN_TAGS = ("bots", "server")  # always offered first in the filter bar
_WORK_RE = re.compile(r"(?:\bwork[-_ ]?report|\bbot[-_ ]report|(?-i:(?:^|[^A-Za-z])[A-Z]{3,}[-_]REPORT)(?![A-Za-z]))", re.I)
_SERVER_RE = re.compile(r"(?<![A-Za-z])(?:watchdog|health|healthcheck|ops|server|uptime|incident|outage|monitor(?:ing)?|"
                        r"status|load|cpu|memory|disk|reboot|vps|systemd|lmkd)(?![A-Za-z])", re.I)
EXT_TYPES = {".html": "text/html", ".htm": "text/html", ".md": "text/markdown", ".markdown": "text/markdown",
             ".txt": "text/plain"}
VIEW_CSP = ("sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; "
            "form-action 'none'; frame-ancestors 'self'")
_lock = threading.Lock()


def bind(nv_mod, srv):
    global nv, server
    nv, server = nv_mod, srv


# ---------------------------------------------------------------- storage

def portal_dir() -> Path:
    return Path(getattr(server, "PORTAL_REPORTS_DIR", "/srv/nullverse-reports"))


def store_dir() -> Path:
    return Path(os.environ.get("NULLVAULT_REPORTS_DIR") or (server.DATA / "reports"))


def items_dir() -> Path:
    return store_dir() / "items"


def trash_dir() -> Path:
    return store_dir() / "trash"


def tags_path() -> Path:
    return store_dir() / "tags.json"


# ---------------------------------------------------------------- tags (view + filter only; never permissions)

def norm_tag(v) -> str | None:
    t = re.sub(r"\s+", " ", str(v if v is not None else "")).strip().lower()[:TAG_LEN].strip()
    return t if USER_TAG_RE.match(t) else None


def clean_user_tags(tags) -> list[str]:
    if not isinstance(tags, list):
        raise ReportError(400, "bad_tags")
    out = []
    for v in tags:
        t = norm_tag(v) if isinstance(v, str) else None
        if t is None:
            raise ReportError(400, "bad_tag")
        if t not in out:
            out.append(t)
    if len(out) > TAG_MAX:
        raise ReportError(400, "too_many_tags")
    return out


def _load_tags() -> dict:
    try:
        d = json.loads(tags_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    m = d.get("tags") if isinstance(d, dict) else None
    if not isinstance(m, dict):
        return {}
    out = {}
    for k, v in m.items():
        if ID_RE.match(str(k)) and isinstance(v, list):
            vs = [t for t in (norm_tag(x) for x in v if isinstance(x, str)) if t]
            if vs:
                out[k] = list(dict.fromkeys(vs))[:TAG_MAX]
    return out


def _save_tags(m: dict) -> None:
    store_dir().mkdir(parents=True, exist_ok=True, mode=0o700)
    server._atomic_write_json(tags_path(), {"version": 1, "tags": {k: v for k, v in sorted(m.items()) if v}})


def auto_tags(rep: dict) -> list[str]:
    """Built-in view tags (John 1:46 PM ET: "View only means to only show those reports from tags, such as bots or
    server"): "bots" = bot and work reports, "server" = watchdog / health / ops reports, plus the source kind
    ("portal" | "page"), "bot:<name>" and "guild:<name>". Derived on every listing; never stored."""
    kind = str(rep.get("kind") or "")
    text = " ".join(str(rep.get(k) or "") for k in ("title", "filename", "source"))
    out = []
    if kind == "bot" or _WORK_RE.search(text):
        out.append("bots")
    if _SERVER_RE.search(text):
        out.append("server")
    if kind in ("portal", "page"):
        out.append(kind)
    if kind == "bot":
        m = _BOT_NAME_RE.match(str(rep.get("filename") or "")) or _BOT_NAME_RE.match(str(rep.get("title") or ""))
        name = m.group(1).lower() if m else ""
        if not name:
            by = str(rep.get("added_by") or "").strip().lower()
            if by not in _BY_SKIP and re.match(r"^[a-z][a-z0-9_-]{1,23}$", by):
                name = by
        if name and name not in ("bot", "work"):
            out.append("bot:" + name)
    for field in ("source", "filename"):
        g = _GUILD_RE.search(str(rep.get(field) or ""))
        if g:
            out.append("guild:" + g.group(1).lower())
            break
    return list(dict.fromkeys(out))


def _with_tags(items: list[dict], tagmap: dict | None = None) -> list[dict]:
    m = _load_tags() if tagmap is None else tagmap
    for r in items:
        a, u = auto_tags(r), list(m.get(r["id"], []))
        r["auto_tags"], r["user_tags"] = a, u
        r["tags"] = list(dict.fromkeys(a + u))
    return items


def set_user_tags(rid: str, tags) -> dict:
    clean = clean_user_tags(tags)
    with _lock:
        rep = find(rid)
        if not rep:
            raise ReportError(404, "not_found")
        m = _load_tags()
        if clean:
            m[rid] = clean
        else:
            m.pop(rid, None)
        _save_tags(m)
    a = auto_tags(rep)
    return {"ok": True, "id": rid, "user_tags": clean, "auto_tags": a, "tags": list(dict.fromkeys(a + clean))}


def all_tags(items: list[dict]) -> list[dict]:
    """Tag -> count over the current list (the filter bar)."""
    counts: dict[str, int] = {}
    for r in items:
        for t in r.get("tags") or []:
            counts[t] = counts.get(t, 0) + 1
    for t in BUILTIN_TAGS:
        counts.setdefault(t, 0)
    def order(kv):
        t = kv[0]
        return (0 if t in BUILTIN_TAGS else 2 if ":" in t else 1, BUILTIN_TAGS.index(t) if t in BUILTIN_TAGS else 0, t)
    return [{"tag": t, "count": n, "builtin": t in BUILTIN_TAGS} for t, n in sorted(counts.items(), key=order)]


def filter_by_tags(items: list[dict], tags) -> list[dict]:
    want = {str(t).strip().lower() for t in (tags or []) if str(t).strip()}
    return [r for r in items if want & set(r.get("tags") or [])] if want else items


def listing(tags=None) -> dict:
    """Optional ?tag=a&tag=b: only the reports that carry any of them (the tag counts still cover the whole list)."""
    allr = list_reports()
    items = filter_by_tags(allr, tags)
    return {"reports": items, "tag_filter": sorted({str(t).strip().lower() for t in (tags or []) if str(t).strip()}), "trash": list_trash(), "portal_writable": portal_writable(), "tags": all_tags(allr),
            "batch_max": BATCH_MAX}


def _clean_text(v, n) -> str:
    s = "" if v is None else str(v)
    s = "".join(c for c in s if c in "\t" or ord(c) >= 32 and not 0x7f <= ord(c) < 0xa0).strip()
    return s[:n]


def _clean_title(v) -> str:
    """One line: whitespace runs (including newlines) become a single space, other control characters go."""
    s = "".join(c for c in ("" if v is None else str(v)) if c.isspace() or ord(c) >= 32 and not 0x7f <= ord(c) < 0xa0)
    return " ".join(s.split())[:MAX_TITLE].strip()


def _title_of_html(head: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", head, re.I | re.S)
    return _html.unescape(m.group(1)).strip() if m else ""


def _title_of_text(text: str) -> str:
    for line in text.splitlines()[:40]:
        line = line.strip()
        if line.startswith("#"):
            return line.lstrip("#").strip()
    return ""


def _portal_items() -> list[dict]:
    out = []
    try:
        files = sorted(portal_dir().glob("*.html"), key=lambda f: f.stat().st_mtime, reverse=True)
    except OSError:
        return out
    for f in files:
        if not PORTAL_NAME.match(f.name) or not f.is_file() or f.is_symlink():
            continue
        try:
            st = f.stat()
            head = f.read_bytes()[:65536].decode("utf-8", "replace")
        except OSError:
            continue
        out.append({"id": "portal." + f.name, "kind": "portal", "title": _clean_title(_title_of_html(head)) or f.stem[:MAX_TITLE],
                    "filename": f.name, "content_type": "text/html", "size": st.st_size, "modified": int(st.st_mtime),
                    "source": "/reports/" + f.name, "web_url": "/reports/" + f.name})
    return out


def _store_items() -> list[dict]:
    out = []
    d = items_dir()
    if not d.is_dir():
        return out
    for mf in d.glob("*.json"):
        try:
            meta = json.loads(mf.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(meta, dict) or not ID_RE.match(str(meta.get("id") or "")) or meta.get("kind") not in ADDABLE:
            continue
        if not (d / (meta["id"] + ".bin")).is_file():
            continue
        out.append({k: meta.get(k) for k in ("id", "kind", "title", "filename", "content_type", "size", "modified",
                                             "source", "sha256", "added_by")})
    return out


def list_reports() -> list[dict]:
    items = _portal_items() + _store_items()
    items.sort(key=lambda r: int(r.get("modified") or 0), reverse=True)
    return _with_tags(items)


def list_trash() -> list[dict]:
    out = []
    d = trash_dir()
    if not d.is_dir():
        return out
    for td in d.iterdir():
        if not TRASH_RE.match(td.name):
            continue
        try:
            meta = json.loads((td / "meta.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        row = {k: meta.get(k) for k in ("trash_id", "id", "kind", "title", "filename", "content_type", "size",
                                        "deleted_at", "deleted_by")}
        row["user_tags"] = [t for t in (meta.get("user_tags") or []) if isinstance(t, str)]
        out.append(row)
    out.sort(key=lambda r: int(r.get("deleted_at") or 0), reverse=True)
    return out


def find(rid: str) -> dict | None:
    if not ID_RE.match(rid or ""):
        return None
    return next((r for r in list_reports() if r["id"] == rid), None)


def content_path(rep: dict) -> Path:
    if rep["kind"] == "portal":
        return portal_dir() / rep["filename"]
    return items_dir() / (rep["id"] + ".bin")


def read_content(rep: dict) -> bytes:
    return content_path(rep).read_bytes()[:MAX_BYTES]


def portal_writable() -> bool:
    return os.access(portal_dir(), os.W_OK | os.X_OK)


def _move(src: Path, dst: Path) -> None:
    """Rename when possible; across filesystems copy, fsync, then unlink the source (never the other way round)."""
    try:
        os.replace(src, dst)
    except OSError as e:
        if getattr(e, "errno", None) != 18:  # EXDEV
            raise
        shutil.copy2(src, dst)
        with open(dst, "rb") as fh:
            os.fsync(fh.fileno())
        src.unlink()


class ReportError(Exception):
    def __init__(self, status: int, error: str):
        super().__init__(error)
        self.status, self.error = status, error


def delete(rid: str, confirm_title: str, by: str) -> dict:
    with _lock:
        rep = find(rid)
        if not rep:
            raise ReportError(404, "not_found")
        if _clean_title(confirm_title) != _clean_title(rep["title"]):
            raise ReportError(409, "title_mismatch")
        if rep["kind"] == "portal" and not portal_writable():
            raise ReportError(503, "portal_read_only")
        tid = "t" + secrets.token_hex(8)
        td = trash_dir() / tid
        td.mkdir(parents=True, mode=0o700)
        meta = {k: v for k, v in rep.items() if k not in ("tags", "auto_tags")}
        meta.update({"trash_id": tid, "deleted_at": int(time.time()), "deleted_by": by})
        try:
            server._atomic_write_json(td / "meta.json", meta)
            _move(content_path(rep), td / "content")
            if rep["kind"] != "portal":
                (items_dir() / (rep["id"] + ".json")).unlink(missing_ok=True)
        except OSError:
            if not (td / "content").exists():
                shutil.rmtree(td, ignore_errors=True)
            raise ReportError(503, "move_failed")
        if rep.get("user_tags"):  # the tags travel with the report (in its trash meta) and come back on restore
            try:
                m = _load_tags(); m.pop(rid, None); _save_tags(m)
            except OSError:
                pass
        return {"ok": True, "trash_id": tid, "id": rid, "title": rep["title"]}


def delete_batch(items, by: str) -> dict:
    """One authorised request, many deletes: each one is the same named delete() as a single delete (to the trash)."""
    if not isinstance(items, list) or not items:
        raise ReportError(400, "bad_request")
    if len(items) > BATCH_MAX:
        raise ReportError(413, "batch_too_large")
    results, seen = [], set()
    for it in items:
        rid = str(it.get("id") or "") if isinstance(it, dict) else ""
        title = str(it.get("title") or "") if isinstance(it, dict) else ""
        if rid in seen:
            results.append({"id": rid, "ok": False, "error": "duplicate"}); continue
        seen.add(rid)
        try:
            r = delete(rid, title, by)
            results.append({"id": rid, "ok": True, "trash_id": r["trash_id"], "title": r["title"]})
        except ReportError as e:
            results.append({"id": rid, "ok": False, "error": e.error})
    n_ok = sum(1 for r in results if r["ok"])
    return {"ok": n_ok == len(results), "deleted": n_ok, "failed": len(results) - n_ok, "results": results}


def restore(tid: str, by: str) -> dict:
    with _lock:
        if not TRASH_RE.match(tid or ""):
            raise ReportError(404, "not_found")
        td = trash_dir() / tid
        try:
            meta = json.loads((td / "meta.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ReportError(404, "not_found")
        if not (td / "content").is_file():
            raise ReportError(404, "not_found")
        if meta.get("kind") == "portal":
            name = str(meta.get("filename") or "")
            if not PORTAL_NAME.match(name):
                raise ReportError(400, "bad_request")
            if not portal_writable():
                raise ReportError(503, "portal_read_only")
            dst = portal_dir() / name
            if dst.exists():
                raise ReportError(409, "name_taken")
            _move(td / "content", dst)
            try:
                os.chmod(dst, 0o644)  # Caddy reads it as "other", as before
            except OSError:
                pass
            rid = "portal." + name
        elif meta.get("kind") in ADDABLE and ID_RE.match(str(meta.get("id") or "")):
            items_dir().mkdir(parents=True, exist_ok=True, mode=0o700)
            if (items_dir() / (meta["id"] + ".bin")).exists():
                raise ReportError(409, "name_taken")
            keep = {k: meta.get(k) for k in ("id", "kind", "title", "filename", "content_type", "size", "modified",
                                              "source", "sha256", "added_by")}
            _move(td / "content", items_dir() / (meta["id"] + ".bin"))
            server._atomic_write_json(items_dir() / (meta["id"] + ".json"), keep)
            rid = meta["id"]
        else:
            raise ReportError(400, "bad_request")
        try:
            ut = clean_user_tags([t for t in (meta.get("user_tags") or []) if isinstance(t, str)][:TAG_MAX])
        except ReportError:
            ut = []
        if ut and ID_RE.match(rid):
            try:
                m = _load_tags(); m[rid] = ut; _save_tags(m)
            except OSError:
                pass
        shutil.rmtree(td, ignore_errors=True)
        return {"ok": True, "id": meta["id"], "title": meta.get("title"), "restored_by": by}


def add(kind: str, data: bytes, filename: str, title: str = "", source: str = "", by: str = "cli", tags=None) -> dict:
    """Sanctioned add path for bot work reports and Page snapshots (never portal: that folder is Caddy's)."""
    if kind not in ADDABLE:
        raise ReportError(400, "bad_kind")
    user_tags = clean_user_tags(list(tags)) if tags else []
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ReportError(400, "empty")
    if len(data) > MAX_BYTES:
        raise ReportError(413, "too_large")
    filename = os.path.basename(_clean_text(filename, 160)) or "report.md"
    ctype = EXT_TYPES.get(os.path.splitext(filename)[1].lower())
    if not ctype:
        raise ReportError(400, "bad_type")
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        raise ReportError(400, "not_utf8")
    t = _clean_title(title) or _clean_title(_title_of_html(text[:65536]) if ctype == "text/html" else _title_of_text(text)) \
        or os.path.splitext(filename)[0]
    rid = f"{kind}.{secrets.token_hex(6)}"
    meta = {"id": rid, "kind": kind, "title": t[:MAX_TITLE], "filename": filename, "content_type": ctype,
            "size": len(data), "modified": int(time.time()), "source": _clean_text(source, MAX_SOURCE),
            "sha256": hashlib.sha256(data).hexdigest(), "added_by": _clean_text(by, 60)}
    with _lock:
        items_dir().mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = items_dir() / (rid + ".bin.tmp")
        tmp.write_bytes(bytes(data))
        os.replace(tmp, items_dir() / (rid + ".bin"))
        server._atomic_write_json(items_dir() / (rid + ".json"), meta)
        if user_tags:
            m = _load_tags(); m[rid] = user_tags; _save_tags(m)
    return meta


def _audit(event: str, **kw):
    try:
        server.vault_audit(event, **kw)
    except Exception:
        pass


# ---------------------------------------------------------------- phone routes (STAGE3 dispatch)

def route(h, method: str, path: str):
    if path == "/api/vault/reports/act":
        if method != "POST":
            return h._json(405, {"error": "method_not_allowed"})
        return _act(h)
    if path == "/api/vault/reports/tags":
        if method != "POST":
            return h._json(405, {"error": "method_not_allowed"})
        d = nv._device_from_bearer(h)
        if not d:
            return
        if int(h.headers.get("Content-Length") or 0) > 16384:
            return h._json(413, {"error": "too_large"})
        body = h._read_json() or {}
        try:
            res = set_user_tags(str(body.get("id") or ""), body.get("tags"))
        except ReportError as e:
            return h._json(e.status, {"error": e.error})
        ip, ua = nv._ctx(h)
        _audit("report_tags", id=res["id"], n=len(res["user_tags"]), device=d["device_id"], ip=ip, ua=ua)
        return h._json(200, res)
    if method != "GET":
        return h._json(405, {"error": "method_not_allowed"})
    d = nv._device_from_bearer(h)
    if not d:
        return
    if path == "/api/vault/reports":
        return h._json(200, listing(urllib.parse.parse_qs(urllib.parse.urlparse(h.path).query).get("tag")))
    if path == "/api/vault/reports/content":
        rid = (urllib.parse.parse_qs(urllib.parse.urlparse(h.path).query).get("id") or [""])[0]
        rep = find(rid)
        if not rep:
            return h._json(404, {"error": "not_found"})
        try:
            text = read_content(rep).decode("utf-8", "replace")
        except OSError:
            return h._json(404, {"error": "not_found"})
        return h._json(200, {"id": rep["id"], "title": rep["title"], "kind": rep["kind"],
                             "content_type": rep["content_type"], "text": text})
    return h._json(404, {"error": "not_found"})


def _act(h):
    r = nv._verify_device_request(h, "report")
    if not r:
        return
    d, p, _att, _pin = r
    op = p.get("report") if isinstance(p.get("report"), dict) else {}
    ip, ua = nv._ctx(h)
    by = "device:" + d["device_id"]
    try:
        if op.get("op") == "delete":
            res = delete(str(op.get("id") or ""), str(op.get("title") or ""), by)
            _audit("report_delete", id=res["id"], trash_id=res["trash_id"], device=d["device_id"], ip=ip, ua=ua)
        elif op.get("op") == "delete_batch":
            res = delete_batch(op.get("items"), by)
            for x in res["results"]:
                if x["ok"]:
                    _audit("report_delete", id=x["id"], trash_id=x["trash_id"], device=d["device_id"], ip=ip, ua=ua, batch=True)
            _audit("report_delete_batch", n=len(res["results"]), deleted=res["deleted"], failed=res["failed"],
                   device=d["device_id"], ip=ip, ua=ua)
        elif op.get("op") == "restore":
            res = restore(str(op.get("trash_id") or ""), by)
            _audit("report_restore", id=res["id"], device=d["device_id"], ip=ip, ua=ua)
        else:
            return h._json(400, {"error": "bad_request"})
    except ReportError as e:
        return h._json(e.status, {"error": e.error})
    return h._json(200, res)


# ---------------------------------------------------------------- web routes (owner cookie session)

WEB_PATHS = {"GET": ("/api/reports", "/api/reports/view"),
             "POST": ("/api/reports/delete", "/api/reports/restore", "/api/reports/upload", "/api/reports/tags",
                      "/api/reports/delete-batch")}


def web_handles(method: str, path: str) -> bool:
    return path in WEB_PATHS.get(method, ())


def web_handle(h, method: str, path: str):
    import sys
    bind(sys.modules.get("nullvault"), sys.modules[type(h).__module__])
    if getattr(h, "portal_host", False):
        return h._json(404, {"error": "not_found"})
    if method == "POST":
        if h.headers.get("Authorization") is not None:
            return h._json(403, {"error": "forbidden", "message": "Owner browser session only."})
        if h.headers.get("Origin") not in server.SSH_ALLOWED_ORIGINS:
            return h._json(403, {"error": "bad_origin"})
        if int(h.headers.get("Content-Length") or 0) > MAX_BYTES * 2 + 8192:
            return h._json(413, {"error": "too_large"})
        h.max_json_bytes = MAX_BYTES * 2 + 8192
    if h._require_owner() is None:
        return
    ip = server.client_ip(h) if hasattr(server, "client_ip") else ""
    if path == "/api/reports":
        return h._json(200, listing(urllib.parse.parse_qs(urllib.parse.urlparse(h.path).query).get("tag")))
    if path == "/api/reports/view":
        rid = (urllib.parse.parse_qs(urllib.parse.urlparse(h.path).query).get("id") or [""])[0]
        rep = find(rid)
        if not rep:
            return h._json(404, {"error": "not_found"})
        try:
            data = read_content(rep)
        except OSError:
            return h._json(404, {"error": "not_found"})
        ctype = "text/html; charset=utf-8" if rep["content_type"] == "text/html" else "text/plain; charset=utf-8"
        return h._send(200, data, ctype, [("Content-Security-Policy", VIEW_CSP), ("X-Content-Type-Options", "nosniff"),
                                          ("Referrer-Policy", "no-referrer")])
    body = h._read_json() or {}
    try:
        if path == "/api/reports/delete":
            res = delete(str(body.get("id") or ""), str(body.get("title") or ""), "owner")
            _audit("report_delete", id=res["id"], trash_id=res["trash_id"], by="owner", ip=ip)
        elif path == "/api/reports/delete-batch":
            res = delete_batch(body.get("items"), "owner")
            for x in res["results"]:
                if x["ok"]:
                    _audit("report_delete", id=x["id"], trash_id=x["trash_id"], by="owner", ip=ip, batch=True)
            _audit("report_delete_batch", n=len(res["results"]), deleted=res["deleted"], failed=res["failed"], by="owner", ip=ip)
        elif path == "/api/reports/tags":
            res = set_user_tags(str(body.get("id") or ""), body.get("tags"))
            _audit("report_tags", id=res["id"], n=len(res["user_tags"]), by="owner", ip=ip)
        elif path == "/api/reports/restore":
            res = restore(str(body.get("trash_id") or ""), "owner")
            _audit("report_restore", id=res["id"], by="owner", ip=ip)
        else:
            content = body.get("content")
            if not isinstance(content, str):
                return h._json(400, {"error": "empty"})
            meta = add(str(body.get("kind") or ""), content.encode("utf-8"), str(body.get("filename") or ""),
                       str(body.get("title") or ""), str(body.get("source") or ""), "owner")
            _audit("report_add", id=meta["id"], kind=meta["kind"], size=meta["size"], by="owner", ip=ip)
            res = {"ok": True, "report": meta}
    except ReportError as e:
        return h._json(e.status, {"error": e.error})
    return h._json(200, res)
