"""Automatic tags derived from fields at ingest (rule_version 1). Manual tags are John's."""
from __future__ import annotations

import re

RULE_VERSION = 1
_SAFE = re.compile(r"[^a-z0-9:._/@-]+")


def _t(prefix: str, value) -> str | None:
    if value in (None, ""):
        return None
    v = _SAFE.sub("-", str(value).lower()).strip("-")[: 63 - len(prefix)]
    return f"{prefix}{v}" if v else None


def auto_tags(row: dict, extra: list[str] | None = None) -> list[str]:
    core_tags = []
    details = row.get("details") or {}
    tags = {
        _t("who:", row.get("actor_id")),
        _t("kind:", row.get("actor_kind")),
        _t("server:", row.get("server_id")),
        _t("action:", (row.get("action") or "").split(".")[0]),
        _t("source:", row.get("stream")),
        _t("project:", row.get("project")),
        _t("job:", row.get("job_id")),
        _t("result:", row.get("result")),
        _t("category:", row.get("category")),
        _t("identity:", row.get("identity_source")),
    }
    if row.get("destructive"):
        tags.add("destructive")
    if row.get("approval_state"):
        tags.add("approval")
        tags.add(_t("approval:", row["approval_state"]))
    if "handoff" in (row.get("action") or ""):
        tags.add("handoff")
    if row.get("result") in ("failed", "denied", "error", "timeout", "blocked_limit"):
        tags.add("flag:problem")
    if row.get("integrity") == "imported":
        tags.add("source:legacy")
        tags.add("not-chained-legacy")
    if row.get("pii"):
        tags.add("pii")
    if row.get("redaction"):
        tags.add("redacted")
    if row.get("identity_source") in ("unverified",):
        tags.add("identity-unverified")
    if isinstance(details, dict) and details.get("_dropped"):
        tags.add("fields-dropped")
    canonical_tags = []
    try:
        import json
        canonical_tags = json.loads(row.get("canonical") or "{}").get("tags") or []
    except ValueError:
        pass
    for t in list(canonical_tags) + list(extra or []) + core_tags:
        tags.add(_t("", t))
    return sorted(t for t in tags if t)
