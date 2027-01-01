"""Human-readable entry shape: every event becomes a card with named sections (council design
section 13). Empty sections are omitted. Times: ET (America/New_York) for display, UTC kept."""
from __future__ import annotations

import json
import urllib.parse
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from nullaudit import chain
from nullaudit.collector.store import column_mismatches

ET = ZoneInfo("America/New_York")
KIND_WORDS = {"admin": "administrator", "editor": "editor (bot)", "relay": "relay", "system": "system",
              "external": "external", "unknown": "unknown"}
IDENT_WORDS = {"ui_session": "Nullink sign-in", "a2a_token": "A2A token", "tailnet_node": "Tailscale device",
               "relay_internal": "relay (internal)", "os_user": "OS account", "unverified": "unverified",
               "legacy_inferred": "inferred from legacy log", "agent": "audit agent"}
RESULT_WORDS = {"ok": "OK", "failed": "Failed", "denied": "Denied", "blocked_limit": "Blocked by plan limit",
                "cancelled": "Cancelled", "awaiting_admin": "Waiting for John", "timeout": "Timed out",
                "error": "Error", "pending": "Pending", "info": "Info", "unknown": "Unknown"}


def parse_utc(s: str) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def fmt_et(s: str) -> str | None:
    dt = parse_utc(s)
    if not dt:
        return None
    loc = dt.astimezone(ET)
    return loc.strftime("%a %b %-d, %Y %-I:%M:%S %p ") + (loc.tzname() or "ET")


def et_day_range(day: str) -> tuple[str, str]:
    """'2026-12-09' (ET calendar day) -> UTC [from, to) strings."""
    d = datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=ET)
    nxt = (d + timedelta(days=1, hours=3)).replace(hour=0, minute=0, second=0, microsecond=0)
    f = lambda x: x.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return f(d), f(nxt)


def restricted_of(canonical: str | None) -> dict | None:
    """The intact-secret block of an entry (Caddy request URI), or None. Never call this for a bot
    without an approved grant."""
    if not canonical or '"restricted"' not in canonical:
        return None
    try:
        r = json.loads(canonical).get("restricted")
    except ValueError:
        return None
    return r if isinstance(r, dict) and r else None


def public_canonical(canonical: str | None) -> str | None:
    """Canonical text with the restricted block replaced by a marker. This is the ONLY form that may
    leave the API toward bots, lists, exports and tags. (It is a display copy, not the hashed text;
    integrity is checked server-side on the real text.)"""
    if not canonical or '"restricted"' not in canonical:
        return canonical
    try:
        obj = json.loads(canonical)
    except ValueError:
        return "{}"
    if "restricted" in obj:
        obj["restricted"] = "withheld (full entry: administrator only, or by approved request)"
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def restricted_section(r: dict) -> dict:
    out = dict(r)
    uri = r.get("uri") or ""
    path, _, rest = uri.partition("?")
    query, _, frag = rest.partition("#")
    out["path"], out["query"] = path, query
    if query:
        out["query_params"] = [{"name": urllib.parse.unquote_plus(k), "value": urllib.parse.unquote_plus(v)}
                               for k, _, v in (p.partition("=") for p in query.split("&") if p)]
    if frag:
        out["fragment"] = frag
    return out


def plain_action(action: str) -> str:
    return (action or "").replace("_", " ").replace(".", " › ")


def integrity_of(e: dict, prev_entry_hash: bytes | None = None) -> dict:
    """Needs a full event row with the REAL canonical text: the displayed columns are checked against it."""
    ok_hash = chain.entry_hash(e["canonical"]) == bytes(e["entry_hash"])
    bad_cols = column_mismatches(e) if ok_hash else []
    edited = f"broken (columns edited: {', '.join(bad_cols)})" if bad_cols else None
    if e.get("integrity") == "imported":
        return {"status": edited or ("not chained (legacy)" if ok_hash else "broken (content edited)"),
                "ok": ok_hash and not bad_cols, "central_seq": e["ingest_seq"], "legacy_source": e.get("legacy_source_id"),
                "legacy_locator": e.get("legacy_locator")}
    status = edited or ("ok" if ok_hash else "broken (entry edited)")
    link_ok = None
    if prev_entry_hash is not None:
        link_ok = bytes(e["prev_hash"]) == prev_entry_hash
        if not link_ok:
            status = "broken (link)"
    return {"status": status, "ok": ok_hash and not bad_cols and link_ok is not False, "server_seq": e.get("server_seq"),
            "central_seq": e["ingest_seq"], "entry_hash": bytes(e["entry_hash"]).hex()[:16]}


def card(e: dict, full: bool = True, integrity: dict | None = None, restricted: dict | None = None,
         has_restricted: bool = False) -> dict:
    """`restricted` is passed ONLY when the viewer may see the full entry (admin, or approved bot);
    then `raw` is the real canonical text. Otherwise the canonical text must already be public."""
    d = e.get("details") or {}
    host = e.get("host") or {}
    sections: dict = {}
    sections["summary"] = e.get("summary") or f"{e.get('actor_id')}: {plain_action(e.get('action'))}"
    sections["who"] = {k: v for k, v in {
        "actor": e.get("actor_id"), "kind": KIND_WORDS.get(e.get("actor_kind"), e.get("actor_kind")),
        "role": e.get("actor_role"), "identity": IDENT_WORDS.get(e.get("identity_source"), e.get("identity_source")),
        "identity_ref": e.get("identity_ref"), "on_behalf_of": e.get("on_behalf_of")}.items() if v}
    sections["what"] = {"action": e.get("action"), "in_words": plain_action(e.get("action")),
                        "category": e.get("category")}
    sections["when"] = {"et": fmt_et(e.get("ts_utc")), "utc": e.get("ts_utc"), "received_utc": e.get("ts_received")}
    where = {k: v for k, v in {
        "server": e.get("server_id"), "hostname": host.get("hostname"), "os": " ".join(x for x in (host.get("os"), host.get("os_version")) if x) or None,
        "tailscale_ip": host.get("tailscale_ip"), "public_ip": host.get("public_ip"), "machine_id": host.get("machine_id"),
        "agent_version": host.get("agent_version"), "project": e.get("project"), "target": e.get("target"),
        "target_type": e.get("target_type"), "source_ip": e.get("src_ip"), "session": e.get("session_id"),
        "source_log": e.get("stream")}.items() if v}
    sections["where"] = where
    if e.get("reason"):
        sections["why"] = e["reason"]
    if e.get("result"):
        sections["result"] = RESULT_WORDS.get(e["result"], e["result"])
    if e.get("job_id"):
        sections["job"] = {"job_id": e["job_id"], "handoff": d.get("handoff")} if d.get("handoff") else {"job_id": e["job_id"]}
    changes = {k: d[k] for k in ("commit", "commits", "sha", "old_sha", "new_sha", "files", "files_changed",
                                 "added", "modified", "deleted", "repo", "ref", "branch") if d.get(k) not in (None, "", [])}
    if changes:
        sections["changes"] = changes
    tags = [t["tag"] if isinstance(t, dict) else t for t in (e.get("tags") or [])]
    flags = []
    if e.get("destructive"):
        flags.append("destructive")
    if e.get("approval_state"):
        flags.append(f"approval: {e['approval_state']}")
    for t in tags:
        if t in ("tamper-suspected", "secret-suspected", "identity-unverified", "identity-unverified-admin",
                 "identity-untrusted-producer", "identity-mismatch", "role-mismatch", "clock-skew", "fork", "silent", "spool-overflow", "gap", "redaction-failed"):
            flags.append(t)
    if e.get("redaction"):
        flags.append(f"secrets removed: {e['redaction'].get('count', '?')}")
    if has_restricted and restricted is None:
        flags.append("full query restricted (administrator, or ask John)")
    if flags:
        sections["flags"] = flags
    sections["integrity"] = integrity or integrity_of(e)
    if restricted is not None:
        sections["restricted"] = restricted_section(restricted)
    if full:
        if d:
            sections["details"] = d
        sections["raw"] = e.get("canonical")
    out = {"event_id": e.get("event_id"), "ingest_seq": e.get("ingest_seq"), "tags": tags,
           "has_full_entry": bool(has_restricted),
           "sections": {k: v for k, v in sections.items() if v not in (None, "", {}, [])}}
    return out
