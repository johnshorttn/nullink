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


def _clean_text(v, n) -> str:
    s = "" if v is None else str(v)
    s = "".join(c for c in s if c in "\t" or ord(c) >= 32 and not 0x7f <= ord(c) < 0xa0).strip()
    return s[:n]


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
        out.append({"id": "portal." + f.name, "kind": "portal", "title": (_title_of_html(head) or f.stem)[:MAX_TITLE],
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
    return items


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
        out.append({k: meta.get(k) for k in ("trash_id", "id", "kind", "title", "filename", "content_type", "size",
                                             "deleted_at", "deleted_by")})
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
        if _clean_text(confirm_title, MAX_TITLE) != rep["title"]:
            raise ReportError(409, "title_mismatch")
        if rep["kind"] == "portal" and not portal_writable():
            raise ReportError(503, "portal_read_only")
        tid = "t" + secrets.token_hex(8)
        td = trash_dir() / tid
        td.mkdir(parents=True, mode=0o700)
        meta = {**rep, "trash_id": tid, "deleted_at": int(time.time()), "deleted_by": by}
        try:
            server._atomic_write_json(td / "meta.json", meta)
            _move(content_path(rep), td / "content")
            if rep["kind"] != "portal":
                (items_dir() / (rep["id"] + ".json")).unlink(missing_ok=True)
        except OSError:
            if not (td / "content").exists():
                shutil.rmtree(td, ignore_errors=True)
            raise ReportError(503, "move_failed")
        return {"ok": True, "trash_id": tid, "id": rid, "title": rep["title"]}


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
        elif meta.get("kind") in ADDABLE and ID_RE.match(str(meta.get("id") or "")):
            items_dir().mkdir(parents=True, exist_ok=True, mode=0o700)
            if (items_dir() / (meta["id"] + ".bin")).exists():
                raise ReportError(409, "name_taken")
            keep = {k: meta.get(k) for k in ("id", "kind", "title", "filename", "content_type", "size", "modified",
                                              "source", "sha256", "added_by")}
            _move(td / "content", items_dir() / (meta["id"] + ".bin"))
            server._atomic_write_json(items_dir() / (meta["id"] + ".json"), keep)
        else:
            raise ReportError(400, "bad_request")
        shutil.rmtree(td, ignore_errors=True)
        return {"ok": True, "id": meta["id"], "title": meta.get("title"), "restored_by": by}


def add(kind: str, data: bytes, filename: str, title: str = "", source: str = "", by: str = "cli") -> dict:
    """Sanctioned add path for bot work reports and Page snapshots (never portal: that folder is Caddy's)."""
    if kind not in ADDABLE:
        raise ReportError(400, "bad_kind")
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
    t = _clean_text(title, MAX_TITLE) or (_title_of_html(text[:65536]) if ctype == "text/html" else _title_of_text(text)) \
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
    if method != "GET":
        return h._json(405, {"error": "method_not_allowed"})
    d = nv._device_from_bearer(h)
    if not d:
        return
    if path == "/api/vault/reports":
        return h._json(200, {"reports": list_reports(), "trash": list_trash(), "portal_writable": portal_writable()})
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
             "POST": ("/api/reports/delete", "/api/reports/restore", "/api/reports/upload")}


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
    if h._require_owner() is None:
        return
    ip = server.client_ip(h) if hasattr(server, "client_ip") else ""
    if path == "/api/reports":
        return h._json(200, {"reports": list_reports(), "trash": list_trash(), "portal_writable": portal_writable()})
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
