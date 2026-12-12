"""Evidence-based job progress for Nullink (the live NBiS job progress view).

Pure, standard-library helpers. They turn what the master worker already records about a job
(state, timestamps and the tail of Codex's 'exec --json' event stream) into a small, sanitized
summary: stages with the time each was first *observed*, the current activity as a coarse
category, test runs and counts, and a stale flag.

Hard rules (tests enforce them):
  * Nothing raw leaves this module: no prompts, no command lines, no command output, no agent
    messages, no file paths, no session ids. Only fixed labels, counts and timestamps.
  * No invented percentages. A stage is either observed (with the evidence time) or not; a plan
    fraction is shown only when Codex itself published a todo list.

The data access is one function ('fetch' in job_progress_service) so the same summaries can be fed
from a future job queue without touching the parsing here.
"""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import time

TERMINAL = {"succeeded", "failed", "cancelled", "timed_out", "interrupted"}
STAGES = [
    ("queued", "Queued"),
    ("started", "Picked up by the worker"),
    ("session", "Workspace locked and agent session started"),
    ("working", "Working (commands or file edits)"),
    ("testing", "Running tests or validation"),
    ("committing", "Committing changes"),
    ("finished", "Finished"),
]
STAGE_KEYS = [k for k, _ in STAGES]
DEFAULT_STALE_AFTER = 600  # seconds without any new output from a running job

_TEST_RUNNERS = [
    ("pytest", re.compile(r"(?:^|[\s/;&|(])(?:py\.test|pytest)(?:\s|$)|-m\s+pytest\b")),
    ("django", re.compile(r"\bmanage\.py\s+test\b")),
    ("unittest", re.compile(r"-m\s+unittest\b")),
    ("npm test", re.compile(r"\b(?:npm|pnpm|yarn)\s+(?:run\s+)?test\b")),
    ("jest", re.compile(r"(?:^|[\s/])(?:jest|vitest)(?:\s|$)")),
    ("playwright", re.compile(r"\bplaywright\s+test\b")),
    ("go test", re.compile(r"\bgo\s+test\b")),
    ("cargo test", re.compile(r"\bcargo\s+test\b")),
    ("tox", re.compile(r"(?:^|[\s/])tox(?:\s|$)")),
    ("validation script", re.compile(r"(?:^|[\s;&|(])(?:python3?(?:\.\d+)?|\./|bash)\s+(?:-\S+\s+)*[\w./-]*?(?:test_[\w-]+|[\w-]*(?:validat|_check|checks|accessibility_workflows)[\w-]*)\.py\b")),
]
_GIT_COMMIT = re.compile(r"\bgit\b(?:\s+-[cC]\s+\S+)*\s+commit\b")
_GIT_READ = re.compile(r"\bgit\b(?:\s+-[cC]\s+\S+)*\s+(?:status|diff|log|show|branch|rev-parse|remote)\b")
_EDIT = re.compile(r"\bapply_patch\b|\.write_text\(|\.write\(|\bsed\s+-i\b|\btee\b|cat\s+>|\bperl\s+-pi\b")
_READ = re.compile(r"^(?:cat|sed\s+-n|rg|grep|ls|find|head|tail|nl|wc|tree|stat|file|less|awk)\b")
_BUILD = re.compile(r"\b(?:pip3?\s+install|npm\s+(?:ci|install|run\s+build)|make|collectstatic|compilemessages|npx\s+tsc)\b")
_DB = re.compile(r"\b(?:psql|pg_ctl|initdb|postgres|createdb|migrate)\b")
_BROWSER = re.compile(r"chrome|playwright|lighthouse|axe\b")
_NWIS_ACQ = re.compile(r"NWIS-LOCK: ACQUIRED NBiS workspace lock: job \S+ unit \S+ token (\d+)")
_NWIS_BUSY = re.compile(r"NWIS FAIL-CLOSED: workspace busy")
_NWIS_FAIL = re.compile(r"NWIS FAIL-CLOSED:")


def _unwrap(cmd) -> str:
    """Codex runs commands as 'bash -lc '<script>''; look at the script for classification only."""
    if isinstance(cmd, list):
        cmd = " ".join(str(c) for c in cmd)
    cmd = str(cmd or "")
    m = re.match(r"^\s*(?:/usr)?(?:/bin/)?(?:ba)?sh\s+-l?c\s+(.*)$", cmd, re.S)
    if m:
        rest = m.group(1).strip()
        try:
            parts = shlex.split(rest)
            if parts:
                return parts[0]
        except ValueError:
            return rest.strip("'\"")
    return cmd


def test_runner(cmd) -> str | None:
    s = _unwrap(cmd)
    for name, rx in _TEST_RUNNERS:
        if rx.search(s):
            return name
    return None


def classify(cmd) -> tuple[str, str]:
    """(kind, label) for a command line. Labels are fixed strings, never the command itself."""
    s = _unwrap(cmd)
    first = s.strip().splitlines()[0].strip() if s.strip() else ""
    runner = test_runner(s)
    if runner:
        return "test", "Running tests (" + runner + ")"
    if _GIT_COMMIT.search(s):
        return "commit", "Committing changes"
    if _EDIT.search(s):
        return "edit", "Editing files"
    if _GIT_READ.search(s):
        return "git", "Reviewing git state"
    if _BUILD.search(s):
        return "build", "Building or installing"
    if _DB.search(s):
        return "db", "Database work"
    if _BROWSER.search(s):
        return "browser", "Browser checks"
    if _READ.match(first):
        return "read", "Reading files"
    if re.match(r"^python3?\b", first):
        return "script", "Running a script"
    return "command", "Running a command"


_PYTEST_SUMMARY = re.compile(r"=+ (.*?) in [\d.]+s(?: \([^)]*\))? =+")
_COUNT = re.compile(r"(\d+) (passed|failed|errors?|skipped|xfailed|xpassed|deselected)")
_RAN = re.compile(r"^Ran (\d+) tests? in [\d.]+s", re.M)
_UNIT_RESULT = re.compile(r"^(OK|FAILED)(?: \(([^)]*)\))?\s*$", re.M)
_JEST = re.compile(r"^Tests:\s+(.*?(\d+) total)", re.M)
_PW = re.compile(r"^\s*(\d+) (passed|failed|flaky|skipped)\b", re.M)


def parse_test_counts(output: str) -> dict | None:
    """Best-effort pass/fail counts from a test runner's summary lines. None when not recognisable."""
    found = test_summary(output)
    return found[0] if found else None


def test_summary(output: str):
    """(counts, fingerprint) for the last test-runner summary in some output, or None.

    The fingerprint (a hash of the summary text, which includes the run's own timing) lets the same
    run be counted once even when the job tails the same log twice. Only counts leave this module."""
    found = _summary(output)
    if not found:
        return None
    counts, text = found
    return counts, hashlib.sha256(text.encode(errors="replace")).hexdigest()[:16]


def _summary(output: str):
    text = str(output or "")[-20000:]
    m = None
    for m in _PYTEST_SUMMARY.finditer(text):
        pass
    if m and _COUNT.search(m.group(1)):
        c = {}
        for n, kind in _COUNT.findall(m.group(1)):
            k = "failed" if kind.startswith("error") else kind
            c[k] = c.get(k, 0) + int(n)
        passed, failed, skipped = c.get("passed", 0) + c.get("xpassed", 0), c.get("failed", 0), c.get("skipped", 0) + c.get("xfailed", 0)
        return {"total": passed + failed + skipped, "passed": passed, "failed": failed, "skipped": skipped}, m.group(0)
    ran = _RAN.findall(text)
    ran_m = list(_RAN.finditer(text))
    res = _UNIT_RESULT.findall(text)
    if ran and res:
        total = int(ran[-1])
        status, detail = res[-1]
        kv = dict((a.strip(), int(b)) for a, b in re.findall(r"(\w+)=(\d+)", detail or ""))
        failed = kv.get("failures", 0) + kv.get("errors", 0) + kv.get("unexpected successes", 0)
        skipped = kv.get("skipped", 0) + kv.get("expected failures", 0)
        return ({"total": total, "passed": max(total - failed - skipped, 0), "failed": failed, "skipped": skipped},
                ran_m[-1].group(0) + "|" + status + (detail or ""))
    j = _JEST.findall(text)
    if j:
        line = j[-1][0]
        get = lambda w: sum(int(x) for x in re.findall(r"(\d+) " + w, line))
        tail = text[text.rfind(line):][:400]
        return {"total": int(j[-1][1]), "passed": get("passed"), "failed": get("failed"), "skipped": get("skipped") + get("todo")}, tail
    pw = _PW.findall(text)
    if pw and any(k == "passed" for _, k in pw) or any(k == "failed" for _, k in pw):
        c = {}
        for n, k in pw:
            c[k] = int(n)
        passed, failed, skipped = c.get("passed", 0) + c.get("flaky", 0), c.get("failed", 0), c.get("skipped", 0)
        return {"total": passed + failed + skipped, "passed": passed, "failed": failed, "skipped": skipped}, text[-400:]
    return None


def new_record(job_id: str, project: str) -> dict:
    return {
        "id": job_id, "project": project, "state": None, "exit_code": None,
        "created_at": None, "started_at": None, "finished_at": None, "updated_at": None,
        "stages": {}, "activity": None, "plan": None, "lock_token": None, "blocked": None,
        "seen_items": [], "open_items": {}, "tests": {}, "test_fps": [], "commands": 0, "file_changes": 0,
        "first_window_truncated": None, "observed_at": None,
    }


def _mark(rec: dict, stage: str, at: float | None) -> None:
    if stage not in rec["stages"] and at:
        rec["stages"][stage] = at


def _test_run(rec: dict, item_id: str, runner: str | None, exit_code, output) -> bool:
    """Record a test run seen as a test command (runner set) or as a runner summary printed by any
    command (e.g. the job tails a background test log). Returns True when something was recorded."""
    runs = rec["tests"]
    found = test_summary(output) if output is not None else None
    fps = rec.setdefault("test_fps", [])
    if found and found[1] in fps:
        found = None  # this exact run was already counted (same summary seen again)
        if runner is None:
            return False
    if runner is None and not found:
        return False
    if found:
        fps.append(found[1])
        del fps[:-200]
    runs[item_id] = {"runner": runner or "test log", "exit_code": exit_code if isinstance(exit_code, int) and runner else None,
                     "counts": found[0] if found else None}
    return True


def ingest(rec: dict, job: dict, now: float | None = None, audit: dict | None = None) -> dict:
    """Fold one status snapshot of a job (as the worker returns it) into a sanitized record.

    'job' is the worker's public row (state, created, updated, output, exit_code, ...). 'audit' holds
    lifecycle times from the worker audit log ({"submit": t, "start": t, "end": t}). Raw text is
    parsed here and discarded; only labels, counts and timestamps are stored.
    """
    now = time.time() if now is None else now
    audit = audit or {}
    rec["state"] = job.get("state") or rec.get("state")
    rec["exit_code"] = job.get("exit_code") if isinstance(job.get("exit_code"), int) else None
    rec["created_at"] = job.get("created") or audit.get("submit") or rec.get("created_at")
    rec["updated_at"] = job.get("updated") or rec.get("updated_at")
    if audit.get("start"):
        rec["started_at"] = audit["start"]
    elif rec["state"] not in (None, "queued", "held") and not rec.get("started_at") and rec["state"] not in ("cancelled",):
        rec["started_at"] = rec["created_at"] if rec.get("first_window_truncated") else now
    if rec["state"] in TERMINAL:
        rec["finished_at"] = audit.get("end") or rec.get("finished_at") or rec["updated_at"]
    _mark(rec, "queued", rec["created_at"])
    if rec["state"] not in (None, "queued", "held"):
        _mark(rec, "started", rec.get("started_at") or rec["updated_at"])
    out = job.get("output") or ""
    lines = out.split("\n")
    seen = set(rec["seen_items"])
    if rec["first_window_truncated"] is None:
        # The worker keeps only the last 32 KB. If we join late and the start of the stream is gone,
        # early evidence may be missing: say so instead of guessing.
        rec["first_window_truncated"] = len(out) >= 32000 and '"thread.started"' not in out
    ts = rec["updated_at"] or now
    if job.get("session"):
        _mark(rec, "session", rec.get("started_at") or ts)
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if not line.startswith("{"):
            m = _NWIS_ACQ.search(line)
            if m:
                rec["lock_token"] = int(m.group(1))
                _mark(rec, "session", ts)
            elif _NWIS_BUSY.search(line):
                rec["blocked"] = "NBiS workspace was busy (another writer held the lock); the job did not start."
            elif _NWIS_FAIL.search(line):
                rec["blocked"] = "The NWIS sandbox refused to start the job (fail-closed)."
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        et = ev.get("type")
        if et == "thread.started":
            _mark(rec, "session", ts)
            continue
        item = ev.get("item") if isinstance(ev.get("item"), dict) else None
        if not item:
            continue
        iid = str(item.get("id") or "")
        it = item.get("type")
        if et == "item.started":
            if iid in seen or iid in rec["open_items"]:
                continue
            if it == "command_execution":
                kind, label = classify(item.get("command"))
                rec["open_items"][iid] = {"kind": kind, "label": label, "since": ts}
                rec["activity"] = {"kind": kind, "label": label, "since": ts, "running": True}
                _mark(rec, "working", ts)
                if kind == "test":
                    _mark(rec, "testing", ts)
                    rec["tests"].setdefault(iid, {"runner": test_runner(item.get("command")), "exit_code": None, "counts": None})
                if kind == "commit":
                    _mark(rec, "committing", ts)
            elif it in ("mcp_tool_call", "web_search", "file_change"):
                label = {"mcp_tool_call": "Calling a tool", "web_search": "Searching the web",
                         "file_change": "Editing files"}[it]
                rec["open_items"][iid] = {"kind": it, "label": label, "since": ts}
                rec["activity"] = {"kind": it, "label": label, "since": ts, "running": True}
                _mark(rec, "working", ts)
            elif it == "todo_list":
                _plan(rec, item)
            continue
        if et == "item.updated" and it == "todo_list":
            _plan(rec, item)
            continue
        if et != "item.completed" or iid in seen:
            continue
        seen.add(iid)
        opened = rec["open_items"].pop(iid, None)
        since = (opened or {}).get("since", ts)
        if it == "command_execution":
            rec["commands"] += 1
            kind, label = classify(item.get("command"))
            _mark(rec, "working", since)
            if kind == "test":
                _mark(rec, "testing", since)
                _test_run(rec, iid, test_runner(item.get("command")), item.get("exit_code"), item.get("aggregated_output"))
            elif _test_run(rec, iid, None, None, item.get("aggregated_output")):
                _mark(rec, "testing", since)  # a test runner's own summary is in this command's output
            if kind == "commit" and item.get("exit_code") == 0:
                _mark(rec, "committing", since)
            rec["activity"] = {"kind": kind, "label": label, "since": ts, "running": False}
        elif it == "file_change":
            n = len(item.get("changes") or []) or 1
            rec["file_changes"] += n
            _mark(rec, "working", since)
            rec["activity"] = {"kind": "edit", "label": "Editing files", "since": ts, "running": False}
        elif it == "agent_message":
            rec["activity"] = {"kind": "message", "label": "Writing a progress note", "since": ts, "running": False}
        elif it == "reasoning":
            rec["activity"] = {"kind": "thinking", "label": "Thinking", "since": ts, "running": False}
        elif it in ("mcp_tool_call", "web_search"):
            rec["activity"] = {"kind": it, "label": "Calling a tool" if it == "mcp_tool_call" else "Searching the web", "since": ts, "running": False}
            _mark(rec, "working", since)
        elif it == "todo_list":
            _plan(rec, item)
    rec["seen_items"] = list(seen)[-2000:]
    if rec["state"] in TERMINAL:
        _mark(rec, "finished", rec["finished_at"] or ts)
        rec["open_items"] = {}
        if rec.get("activity"):
            rec["activity"]["running"] = False
    rec["observed_at"] = now
    return rec


def _plan(rec: dict, item: dict) -> None:
    items = item.get("items") if isinstance(item.get("items"), list) else []
    if items:
        done = sum(1 for i in items if isinstance(i, dict) and i.get("completed"))
        rec["plan"] = {"done": done, "total": len(items)}


def _tests_summary(rec: dict) -> dict:
    runs = list(rec.get("tests", {}).values())
    out = {"runs": len(runs), "runs_passed": 0, "runs_failed": 0, "runs_unknown": 0,
           "counted_runs": 0, "total": 0, "passed": 0, "failed": 0, "skipped": 0, "runners": []}
    for r in runs:
        c = r.get("counts")
        ok = (c.get("failed", 0) == 0) if c else (r.get("exit_code") == 0 if isinstance(r.get("exit_code"), int) else None)
        if ok is True:
            out["runs_passed"] += 1
        elif ok is False:
            out["runs_failed"] += 1
        else:
            out["runs_unknown"] += 1
        if r.get("runner") and r["runner"] not in out["runners"]:
            out["runners"].append(r["runner"])
        c = r.get("counts")
        if c:
            out["counted_runs"] += 1
            for k in ("total", "passed", "failed", "skipped"):
                out[k] += int(c.get(k) or 0)
    return out


def public_view(rec: dict, now: float | None = None, stale_after: int = DEFAULT_STALE_AFTER) -> dict:
    """The only shape that leaves the sidecar / Nullink. Whitelisted fields, fixed labels."""
    now = time.time() if now is None else now
    state = rec.get("state") or "unknown"
    running = state in ("running", "cancelling")
    stages = [{"key": k, "label": label, "observed_at": rec["stages"].get(k)} for k, label in STAGES]
    observed = [s["key"] for s in stages if s["observed_at"]]
    current = observed[-1] if observed else None
    start = rec.get("started_at")
    end = rec.get("finished_at") if state in TERMINAL else None
    elapsed = None
    if start:
        elapsed = max(0, int((end or now) - start))
    wait = int(start - rec["created_at"]) if start and rec.get("created_at") else None
    last = rec.get("updated_at")
    quiet = int(now - last) if last else None
    act = rec.get("activity")
    activity = None
    if act:
        activity = {"kind": str(act.get("kind")), "label": str(act.get("label")),
                    "since": act.get("since"), "running": bool(act.get("running")) and running}
    if state == "queued":
        activity = {"kind": "queued", "label": "Waiting for the worker", "since": rec.get("created_at"), "running": False}
    if state == "held":
        activity = {"kind": "queued", "label": "Waiting in the Nullink job queue", "since": rec.get("created_at"), "running": False}
    return {
        "id": str(rec.get("id")), "short_id": str(rec.get("id"))[:8], "project": rec.get("project"),
        "state": state, "terminal": state in TERMINAL, "exit_code": rec.get("exit_code"),
        "created_at": rec.get("created_at"), "started_at": start, "finished_at": end,
        "updated_at": last, "elapsed_s": elapsed, "queue_wait_s": wait,
        "seconds_since_update": quiet,
        "stale": bool(running and quiet is not None and quiet > stale_after),
        "stages": stages, "current_stage": current,
        "progress": ({"kind": "plan", "done": rec["plan"]["done"], "total": rec["plan"]["total"]}
                     if rec.get("plan") else {"kind": "indeterminate" if running else ("complete" if state in TERMINAL else "unknown")}),
        "activity": activity, "tests": _tests_summary(rec),
        "counts": {"commands": int(rec.get("commands") or 0), "file_changes": int(rec.get("file_changes") or 0)},
        "lock_token": rec.get("lock_token"), "blocked": rec.get("blocked"),
        "evidence_complete": not rec.get("first_window_truncated"),
        "queue": public_queue(rec.get("queue")),
    }


QUEUE_STATES = ("pending", "awaiting_approval", "ready", "dispatched", "running", "awaiting_review", "blocked", "paused",
                "quarantined", "succeeded", "failed", "cancelled", "stopped")
_QWORD = re.compile(r"^[a-z0-9_:.-]{0,40}$")


def public_queue(q):
    """Whitelisted Nullink job queue fields for one job (from nullink-jobq's read-only views)."""
    if not isinstance(q, dict) or q.get("state") not in QUEUE_STATES:
        return None
    def word(v):
        v = str(v or "")
        return v if _QWORD.match(v) else ""
    att = str(q.get("attempt") or "")
    return {"state": q["state"], "worker": word(q.get("worker")), "reason": word(q.get("reason")),
            "attempt": att if re.match(r"^\d{1,2}/\d{1,2}$", att) else "", "handoffs": int(q.get("handoffs") or 0),
            "mode": word(q.get("mode")), "needs_approval": bool(q.get("needs_approval")),
            "needs_review": bool(q.get("needs_review"))}
