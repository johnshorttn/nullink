"""Finance tools for the Nullink MCP gateways (private personal-finance portal).

Only two callers ever see or run these tools:
  * jinx - the OAuth gateway's chatgpt.com client (the Nullink "chatgpt" session).
  * morc - the static gateway, but only with a separate finance caller bearer whose
           SHA-256 is listed in FINANCE_MCP_CALLERS_FILE. That bearer gets finance tools only.
The chatgpt static token, other OAuth clients, guests and the master admin token get none.

Calls go over loopback to the finance app (FINANCE_URL, default http://127.0.0.1:18926) with the
process's own finance bot token (FINANCE_TOKEN_FILE). The finance app enforces the bot's scope again.
Nothing here logs arguments, results or tokens.

Environment:
    FINANCE_URL                 Finance app base URL (default http://127.0.0.1:18926; loopback only)
    FINANCE_HOST                Host header (default finance.nullverse.cloud)
    FINANCE_TOKEN_FILE          This process's finance bot token file (tools are hidden when unset/unreadable)
    FINANCE_MCP_CALLERS_FILE    JSON {"callers": {"morc": {"sha256": "..."}}} for the static gateway
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_PRINCIPALS = ("jinx", "morc")
MAX_RESPONSE = 8 * 1024 * 1024
DATE = {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$"}
SCALAR = {"type": ["string", "number", "integer", "boolean", "null"]}
PARAMS = {"oneOf": [{"type": "array", "items": SCALAR, "maxItems": 200}, {"type": "object", "additionalProperties": SCALAR}]}
SQL = {"type": "string", "minLength": 1, "maxLength": 20000}
PAYROLL_ACTIONS = ("record", "profile/propose", "profile/approve", "calculate", "freeze", "stub/preview", "stub/confirm",
                   "retention", "project", "match")


def _tool(name, description, properties=None, required=None, write=False):
    return {"name": name, "description": description,
            "inputSchema": {"type": "object", "properties": properties or {}, "required": required or [],
                            "additionalProperties": False},
            "annotations": {"readOnlyHint": not write, "destructiveHint": write, "idempotentHint": not write,
                            "openWorldHint": False}}


TOOLS = [
    _tool("finance_whoami", "Show which finance bot identity and scope this connector uses."),
    _tool("finance_dashboard", "Read the finance dashboard (accounts, bills, review queue) for a month.",
          {"month": {"type": "string", "pattern": r"^\d{4}-\d{2}$", "description": "YYYY-MM; default current month"}}),
    _tool("finance_payroll_summary", "Read the payroll lab summary (manual payroll records, profiles, projections)."),
    _tool("finance_paycheck_summary", "Read imported paycheck CSV totals: row counts, pay-date range, per-year gross/deductions/net, import history."),
    _tool("finance_paychecks", "List imported paychecks (optionally for one year), or one paycheck with its earning/deduction lines, deposits and verification row.",
          {"year": {"type": "string", "pattern": r"^\d{4}$"}, "pay_date": DATE}),
    _tool("finance_payroll_verification", "Computed verification checks per paycheck (gross = earnings, deductions = lines, net, deposits, YTD, SS/Medicare/FIT vs verification.csv)."),
    _tool("finance_import_transactions_preview", "Preview a bank-transaction CSV import (date,description,amount,account). Returns a token for commit.",
          {"csv": {"type": "string", "minLength": 1, "maxLength": 4000000}}, ["csv"], True),
    _tool("finance_import_transactions_commit", "Commit a previewed bank-transaction import.", {"token": {"type": "string", "minLength": 8, "maxLength": 200}}, ["token"], True),
    _tool("finance_review", "Create or edit a bill, or review/categorize a transaction (same body as the portal's /api/review).",
          {"body": {"type": "object"}}, ["body"], True),
    _tool("finance_payroll_action", "Run a payroll-lab action (" + ", ".join(PAYROLL_ACTIONS) + ") with its JSON body.",
          {"action": {"type": "string", "enum": list(PAYROLL_ACTIONS)}, "body": {"type": "object"}}, ["action", "body"], True),
    _tool("finance_payroll_csv_preview", "Validate a paystub CSV bundle and preview what would be imported. files maps file name to CSV text: paychecks.csv, earnings.csv, deductions.csv (required), deposit_matches.csv, verification.csv (optional). Returns a token for commit; already-imported paychecks count as duplicates.",
          {"files": {"type": "object", "additionalProperties": {"type": "string", "maxLength": 2000000}}}, ["files"], True),
    _tool("finance_payroll_csv_commit", "Commit a previewed paystub CSV bundle (atomic; duplicates skipped).", {"token": {"type": "string", "minLength": 8, "maxLength": 200}}, ["token"], True),
    _tool("finance_payroll_csv_delete", "Delete one imported paycheck and its lines, deposits and verification row.", {"pay_date": DATE}, ["pay_date"], True),
    _tool("finance_db_query", "Run ONE read-only SQL statement on the finance DB with bound params (no PRAGMA/ATTACH/DDL). Returns columns and up to limit rows.",
          {"sql": SQL, "params": PARAMS, "limit": {"type": "integer", "minimum": 1, "maximum": 1000}}, ["sql"]),
    _tool("finance_db_execute", "Run INSERT/UPDATE/DELETE statements (optionally RETURNING) in ONE transaction with bound params; all or nothing. Give sql+params, or statements=[{sql, params}] (max 50). Schema changes, PRAGMA, ATTACH and the bot_audit table are denied.",
          {"sql": SQL, "params": PARAMS,
           "statements": {"type": "array", "maxItems": 50, "items": {"type": "object", "properties": {"sql": SQL, "params": PARAMS}, "required": ["sql"], "additionalProperties": False}}},
          [], True),
]
# Bulk 500 review tools (verbatim from MCP_SCHEMAS.json / commit 72a46c7)
BULK_TOOLS = json.loads('[{"annotations": {"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}, "description": "Read-only preview for 1-500 provisional AI household_transaction overlays. Validates eligibility, duplicates, provisional rules (unreviewed/unallocated/exact ai-unknown), and returns a short-lived identity- and payload-bound HMAC preview_token when ready_to_commit is true.", "endpoint": "POST /api/review/bulk/preview", "inputSchema": {"additionalProperties": false, "properties": {"idempotency_key": {"pattern": "^[A-Za-z0-9._:-]{8,128}$", "type": "string"}, "items": {"items": {"additionalProperties": false, "properties": {"account": {"maxLength": 2000, "minLength": 1, "type": "string"}, "decision": {"enum": ["unreviewed"], "type": "string"}, "entity": {"enum": ["household_transaction"], "type": "string"}, "expected_updated_at": {"type": "null"}, "justification": {"maxLength": 4000, "type": "string"}, "kind": {"enum": ["unclassified", "expense", "income", "transfer", "cash", "installment", "zero"], "type": "string"}, "paid_by": {"enum": ["unallocated"], "type": "string"}, "responsibility": {"enum": ["unallocated"], "type": "string"}, "revised_cents": {"type": "null"}, "splits": {"maxItems": 0, "type": "array"}, "tags": {"description": "Comma-separated tags; use exact \'ai-unknown\' for ambiguity.", "maxLength": 500, "minLength": 1, "type": "string"}, "tx": {"maxLength": 2000, "minLength": 1, "type": "string"}}, "required": ["account", "tx", "kind", "tags", "decision", "justification", "paid_by", "responsibility", "expected_updated_at"], "type": "object"}, "maxItems": 500, "minItems": 1, "type": "array"}}, "required": ["idempotency_key", "items"], "type": "object"}, "name": "finance_review_bulk_preview"}, {"annotations": {"destructiveHint": true, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": false}, "description": "Atomic commit for 1-500 previewed provisional AI household_transaction overlays. Requires unexpired identity- and payload-bound preview_token + matching idempotency_key + exact items. All-or-nothing BEGIN IMMEDIATE transaction; idempotent on exact replay; writes batch_id audit record.", "endpoint": "POST /api/review/bulk/commit", "inputSchema": {"additionalProperties": false, "properties": {"idempotency_key": {"pattern": "^[A-Za-z0-9._:-]{8,128}$", "type": "string"}, "items": {"items": {"additionalProperties": false, "properties": {"account": {"maxLength": 2000, "minLength": 1, "type": "string"}, "decision": {"enum": ["unreviewed"], "type": "string"}, "entity": {"enum": ["household_transaction"], "type": "string"}, "expected_updated_at": {"type": "null"}, "justification": {"maxLength": 4000, "type": "string"}, "kind": {"enum": ["unclassified", "expense", "income", "transfer", "cash", "installment", "zero"], "type": "string"}, "paid_by": {"enum": ["unallocated"], "type": "string"}, "responsibility": {"enum": ["unallocated"], "type": "string"}, "revised_cents": {"type": "null"}, "splits": {"maxItems": 0, "type": "array"}, "tags": {"description": "Comma-separated tags; use exact \'ai-unknown\' for ambiguity.", "maxLength": 500, "minLength": 1, "type": "string"}, "tx": {"maxLength": 2000, "minLength": 1, "type": "string"}}, "required": ["account", "tx", "kind", "tags", "decision", "justification", "paid_by", "responsibility", "expected_updated_at"], "type": "object"}, "maxItems": 500, "minItems": 1, "type": "array"}, "preview_token": {"maxLength": 2048, "minLength": 16, "type": "string"}}, "required": ["preview_token", "idempotency_key", "items"], "type": "object"}, "name": "finance_review_bulk_commit"}, {"annotations": {"destructiveHint": true, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": false}, "description": "Safe rollback of a committed bulk categorization batch_id. Deletes ONLY unchanged AI-created overlays (matching created updated_at and row SHA-256) and preserves any manually edited overlay untouched.", "endpoint": "POST /api/review/bulk/rollback", "inputSchema": {"additionalProperties": false, "properties": {"batch_id": {"pattern": "^bulk_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{16}$", "type": "string"}}, "required": ["batch_id"], "type": "object"}, "name": "finance_review_bulk_rollback"}, {"annotations": {"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}, "description": "Strictly read-only recovery/status lookup for a bulk categorization batch by idempotency_key or batch_id, scoped to authenticated caller identity. Returns sanitized batch metadata/counts only (zero private transaction details) so callers can safely recover from expired-token uncertain commits.", "endpoint": "GET /api/review/bulk/status", "inputSchema": {"additionalProperties": false, "properties": {"batch_id": {"pattern": "^bulk_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{16}$", "type": "string"}, "idempotency_key": {"pattern": "^[A-Za-z0-9._:-]{8,128}$", "type": "string"}}, "required": [], "type": "object"}, "name": "finance_review_bulk_status"}]')
TOOLS = TOOLS + BULK_TOOLS

TOOL_NAMES = frozenset(t["name"] for t in TOOLS)


def is_finance_tool(name: str) -> bool:
    return name in TOOL_NAMES


def _read(path: str | None) -> str:
    if not path:
        return ""
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return ""


def _token() -> str:
    token = _read(os.environ.get("FINANCE_TOKEN_FILE"))
    return token if 20 <= len(token) <= 256 else ""


def configured() -> bool:
    return bool(_token())


def tool_specs(principal: str | None) -> list[dict]:
    if principal not in ALLOWED_PRINCIPALS or not configured():
        return []
    return [dict(t) for t in TOOLS]


def caller_for_bearer(bearer: str) -> str | None:
    """Static-gateway finance caller for this bearer, or None. Constant-time compare against stored hashes."""
    if not isinstance(bearer, str) or not 20 <= len(bearer) <= 256:
        return None
    raw = _read(os.environ.get("FINANCE_MCP_CALLERS_FILE"))
    if not raw:
        return None
    try:
        callers = json.loads(raw).get("callers", {})
    except (ValueError, AttributeError):
        return None
    digest = hashlib.sha256(bearer.encode()).hexdigest()
    found = None
    for name, entry in sorted(callers.items()) if isinstance(callers, dict) else []:
        if name not in ALLOWED_PRINCIPALS or not isinstance(entry, dict) or entry.get("enabled") is False:
            continue
        expected = entry.get("sha256")
        if isinstance(expected, str) and len(expected) == 64 and hmac.compare_digest(digest, expected.lower()):
            found = name
    return found


def _base() -> str:
    base = os.environ.get("FINANCE_URL", "http://127.0.0.1:18926").rstrip("/")
    host = urllib.parse.urlsplit(base).hostname
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("FINANCE_URL must be loopback")
    return base


def _request(method: str, path: str, body=None, content_type="application/json"):
    token = _token()
    if not token:
        raise ValueError("finance tools are not configured")
    host = os.environ.get("FINANCE_HOST", "finance.nullverse.cloud")
    headers = {"Host": host, "Authorization": "Bearer " + token, "Accept": "application/json"}
    data = None
    if method == "POST":
        data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers.update({"Content-Type": content_type, "Origin": "https://" + host, "X-Finance-Request": "1"})
    req = urllib.request.Request(_base() + path, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=60) as resp:
            raw = resp.read(MAX_RESPONSE + 1)
            ctype = resp.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            parsed = json.loads(exc.read(65536) or b"{}")
            detail = str(parsed.get("error", ""))[:500] if isinstance(parsed, dict) else ""
        except ValueError:
            detail = ""
        finally:
            exc.close()
        raise ValueError(f"finance API {exc.code}" + (f": {detail}" if detail else "")) from None
    except (urllib.error.URLError, OSError) as exc:
        raise ValueError(f"finance API unreachable ({type(exc).__name__})") from None
    if len(raw) > MAX_RESPONSE:
        raise ValueError("finance API response too large")
    if "application/json" in ctype:
        return json.loads(raw)
    return {"content_type": ctype.split(";")[0], "text": raw.decode("utf-8", "replace")}


def _query(params: dict) -> str:
    clean = {k: v for k, v in params.items() if v is not None}
    return ("?" + urllib.parse.urlencode(clean)) if clean else ""


def _check(name: str, arguments: dict) -> dict:
    spec = next(t for t in TOOLS if t["name"] == name)
    schema = spec["inputSchema"]
    if not isinstance(arguments, dict):
        raise ValueError("Invalid arguments")
    extra = set(arguments) - set(schema["properties"])
    if extra:
        raise ValueError("Unknown argument(s): " + ", ".join(sorted(extra)))
    missing = set(schema["required"]) - set(arguments)
    if missing:
        raise ValueError("Missing argument(s): " + ", ".join(sorted(missing)))
    for key, value in arguments.items():
        prop = schema["properties"][key]
        pattern = prop.get("pattern")
        if pattern and (not isinstance(value, str) or not re.fullmatch(pattern, value)):
            raise ValueError("Invalid " + key)
        if prop.get("type") == "string" and not isinstance(value, str):
            raise ValueError("Invalid " + key)
        if prop.get("type") == "object" and not isinstance(value, dict):
            raise ValueError("Invalid " + key)
        if "enum" in prop and value not in prop["enum"]:
            raise ValueError("Invalid " + key)
    return arguments


def call_tool(name: str, arguments: dict, principal: str | None):
    if principal not in ALLOWED_PRINCIPALS or not is_finance_tool(name):
        raise ValueError(f"Unknown tool: {name}")
    a = _check(name, arguments or {})
    if name == "finance_whoami":
        return _request("GET", "/api/bot/whoami")
    if name == "finance_dashboard":
        return _request("GET", "/api/dashboard" + _query({"month": a.get("month")}))
    if name == "finance_payroll_summary":
        return _request("GET", "/api/payroll/summary")
    if name == "finance_paycheck_summary":
        return _request("GET", "/api/payroll/csv/summary")
    if name == "finance_paychecks":
        return _request("GET", "/api/payroll/csv/paychecks" + _query({"year": a.get("year"), "pay_date": a.get("pay_date")}))
    if name == "finance_payroll_verification":
        return _request("GET", "/api/payroll/csv/verification?format=json")
    if name == "finance_import_transactions_preview":
        return _request("POST", "/api/import/preview", a["csv"], "text/csv")
    if name == "finance_import_transactions_commit":
        return _request("POST", "/api/import/commit", {"token": a["token"]})
    if name == "finance_review":
        return _request("POST", "/api/review", a["body"])
    if name == "finance_payroll_action":
        return _request("POST", "/api/payroll/" + a["action"], a["body"])
    if name == "finance_payroll_csv_preview":
        if not a["files"] or len(a["files"]) > 8 or not all(isinstance(v, str) for v in a["files"].values()):
            raise ValueError("files must map 1-8 CSV file names to text")
        return _request("POST", "/api/payroll/csv/preview", {"files": a["files"]})
    if name == "finance_payroll_csv_commit":
        return _request("POST", "/api/payroll/csv/commit", {"token": a["token"]})
    if name == "finance_payroll_csv_delete":
        return _request("POST", "/api/payroll/csv/delete", {"pay_date": a["pay_date"]})
    if name == "finance_db_query":
        return _request("POST", "/api/db/query", a)
    if name == "finance_review_bulk_preview":
        if not isinstance(a["items"], list) or not (1 <= len(a["items"]) <= 500):
            raise ValueError("items must contain 1-500 objects")
        return _request("POST", "/api/review/bulk/preview", {"idempotency_key": a["idempotency_key"], "items": a["items"]})
    if name == "finance_review_bulk_commit":
        if not isinstance(a["items"], list) or not (1 <= len(a["items"]) <= 500):
            raise ValueError("items must contain 1-500 objects")
        return _request("POST", "/api/review/bulk/commit", {"preview_token": a["preview_token"], "idempotency_key": a["idempotency_key"], "items": a["items"]})
    if name == "finance_review_bulk_rollback":
        return _request("POST", "/api/review/bulk/rollback", {"batch_id": a["batch_id"]})
    if name == "finance_review_bulk_status":
        if not a.get("idempotency_key") and not a.get("batch_id"):
            raise ValueError("Provide idempotency_key or batch_id")
        return _request("GET", "/api/review/bulk/status" + _query({"idempotency_key": a.get("idempotency_key"), "batch_id": a.get("batch_id")}))
    if name == "finance_db_execute":
        if ("statements" in a) == ("sql" in a):
            raise ValueError("Give either sql (+params) or statements")
        return _request("POST", "/api/db/execute", a)
    raise ValueError(f"Unknown tool: {name}")
