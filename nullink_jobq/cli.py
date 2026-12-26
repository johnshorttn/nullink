"""nullink-jobq: command line for the Nullink job queue.

Signed commands use YOUR OWN key: --as <principal> (default $NULLINK_JOBQ_ID or $USER) and
--key <path> (default ~/.config/nullink-jobq/<principal>.key, must be 0600/0400). Examples:

  nullink-jobq inbox                         what is waiting for me (content-free)
  nullink-jobq get <job>                     non-secret job fields
  nullink-jobq ack <delivery>                take a dispatched job (returns epoch + lease token)
  nullink-jobq review <job> approve          reviewer / John
  nullink-jobq record-approval <job> --evidence-file F   Morc only: John's own chat approval
  nullink-jobq health | progress | digest    operator views (no key needed; socket group)
  nullink-jobq submit --worker codex|cursor|perplexity (--prompt-file F | --prompt-stdin) [--request-key K]
                                             project leads only (Jinx, Morc): queue an NBiS job for Codex or Cursor
  nullink-jobq status <job>                  project leads: queue state + master state + result output tail
Root/maintenance (direct DB as the service user): bootstrap, verify-audit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import sys

from .client import DEFAULT_SOCKET, Client, JobqError


def _key_for(principal, path):
    from .keys import load_private
    path = path or os.environ.get("NULLINK_JOBQ_KEY") or os.path.join(
        os.path.expanduser("~"), ".config", "nullink-jobq", f"{principal}.key")
    return load_private(path)


def _client(a, signed=True):
    principal = a.as_ or os.environ.get("NULLINK_JOBQ_ID") or pwd.getpwuid(os.getuid()).pw_name
    return Client(a.socket, principal, _key_for(principal, a.key) if signed else None)


def _print(obj):
    print(json.dumps(obj, indent=1, default=str, sort_keys=True))


def cmd_bootstrap(a):
    """Idempotent: principals (public keys only), role bindings, wake routes. Run as the service user."""
    from . import Actor, SYSTEM
    from .identity import Keyring, Principals, fingerprint
    from .keys import load_public
    from .roles import Roles
    from .store import Store
    from .wake import WakeService, AdapterRegistry
    spec = json.load(open(a.file))
    st = Store(spec["dsn"])
    pr = Principals(st, Keyring())
    roles = Roles(st, pr)
    out = {"principals": [], "bindings": [], "routes": []}
    for p in spec["principals"]:
        pub = load_public(p["pubkey_file"]) if p.get("pubkey_file") else None
        cur = pr.get(p["id"])
        if cur is None:
            pr.register(SYSTEM, p["id"], p["kind"], p.get("display", p["id"]), pub, key_label=p.get("key_label", ""),
                        may_record_approval=bool(p.get("may_record_approval")))
            out["principals"].append({"id": p["id"], "registered": True, "fp": fingerprint(pub) if pub else None})
        else:
            same = (cur["key_fp"] == (fingerprint(pub) if pub else None))
            out["principals"].append({"id": p["id"], "registered": False, "key_matches": same})
    # the administrator decided these bindings himself (chat, 2026-12-12); recorded as his decision
    john = Actor(spec["admin"], "admin", spec.get("admin_identity_source", "bootstrap"))
    for b in spec["bindings"]:
        cur = roles.current(b["project"], b.get("scope_kind", "project"), b.get("scope_value", ""), b["role"])
        if cur is not None and cur["principal_id"] == b["principal"]:
            out["bindings"].append({**b, "version": cur["version"], "changed": False})
            continue
        ver = cur["version"] if cur else roles._max_version(b["project"], b.get("scope_kind", "project"), b.get("scope_value", ""), b["role"])
        r = roles.bind(john, b["project"], b.get("scope_kind", "project"), b.get("scope_value", ""), b["role"], b["principal"],
                       ver, spec.get("reason", "bootstrap"))
        out["bindings"].append({**b, **r, "changed": True})
    ws = WakeService(st, AdapterRegistry())
    for r in spec.get("routes", []):
        ws.set_route(john, r["principal"], r["adapter"], r.get("priority", 10), bool(r.get("allow_unverified")))
        out["routes"].append(r)
    _print(out)


def cmd_verify_audit(a):
    from .store import Store
    st = Store(a.dsn)
    ok, bad, why = st.audit.verify()
    seq, h = st.audit.head()
    _print({"ok": ok, "first_bad_seq": bad, "reason": why, "head_seq": seq, "head_hash": h})
    sys.exit(0 if ok else 1)


def main(argv=None):
    p = argparse.ArgumentParser(prog="nullink-jobq", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--socket", default=os.environ.get("NULLINK_JOBQ_SOCKET", DEFAULT_SOCKET))
    p.add_argument("--as", dest="as_")
    p.add_argument("--key")
    sub = p.add_subparsers(dest="cmd", required=True)
    for n in ("health", "digest", "admin-view"):
        sub.add_parser(n)
    pp = sub.add_parser("progress"); pp.add_argument("--project", default="nbis")
    sub.add_parser("inbox")
    g = sub.add_parser("get"); g.add_argument("job")
    k = sub.add_parser("ack"); k.add_argument("delivery", type=int)
    rv = sub.add_parser("review"); rv.add_argument("job"); rv.add_argument("verdict", choices=("approve", "changes_requested"))
    ra = sub.add_parser("record-approval", help="Morc only: record John's own approval from Morc's chat")
    ra.add_argument("job"); ra.add_argument("--approver", default="john")
    ra.add_argument("--evidence-file", required=True, help="file holding John's exact words + chat reference (only its sha256 is sent)")
    sd = sub.add_parser("send"); sd.add_argument("type"); sd.add_argument("payload", nargs="?", default="{}")
    sm = sub.add_parser("submit", help="project leads only: queue an NBiS job for codex, cursor or perplexity")
    sm.add_argument("--worker", choices=("codex", "cursor", "perplexity"), default="codex")
    sm.add_argument("--project", default="nbis")
    g2 = sm.add_mutually_exclusive_group(required=True)
    g2.add_argument("--prompt-file"); g2.add_argument("--prompt-stdin", action="store_true")
    sm.add_argument("--request-key", help="reuse only to retry the identical submission (default: random)")
    st = sub.add_parser("status", help="project leads: queue + master state and result tail")
    st.add_argument("job")
    bs = sub.add_parser("bootstrap"); bs.add_argument("file")
    va = sub.add_parser("verify-audit"); va.add_argument("--dsn", default="dbname=nullink_jobq host=/run/postgresql")
    a = p.parse_args(argv)
    try:
        if a.cmd in ("health", "digest", "admin-view", "progress"):
            op = {"admin-view": "admin_view"}.get(a.cmd, a.cmd)
            req = {"op": op}
            if a.cmd == "progress":
                req["project"] = a.project
            return _print(Client(a.socket).request(req))
        if a.cmd == "bootstrap":
            return cmd_bootstrap(a)
        if a.cmd == "verify-audit":
            return cmd_verify_audit(a)
        c = _client(a)
        if a.cmd == "submit":
            import hashlib, uuid
            prompt = sys.stdin.read() if a.prompt_stdin else open(a.prompt_file, encoding="utf-8").read()
            payload = {"project": a.project, "worker": a.worker,
                       "prompt_hash": hashlib.sha256(prompt.encode()).hexdigest(),
                       "request_key": a.request_key or uuid.uuid4().hex}
            resp = c.request({"op": "submit", "envelope": c.envelope("job.submit", payload), "prompt": prompt})
            _print(resp)
            sys.exit(0 if resp.get("ok") else 2)
        if a.cmd == "status":
            resp = c.request({"op": "job_status", "envelope": c.envelope("job.status", {"job_id": a.job})})
            _print(resp)
            sys.exit(0 if resp.get("ok") else 2)
        if a.cmd == "inbox":
            return _print(c.send("inbox.list", {}))
        if a.cmd == "get":
            return _print(c.send("job.get", {"job_id": a.job}))
        if a.cmd == "ack":
            return _print(c.send("delivery.ack", {"delivery_id": a.delivery}))
        if a.cmd in ("review", "record-approval"):
            job = c.send("job.get", {"job_id": a.job})
            if a.cmd == "review":
                return _print(c.send("review.submit", {"job_id": a.job, "expected_revision": job["revision"], "verdict": a.verdict}))
            ev = hashlib.sha256(open(a.evidence_file, "rb").read()).hexdigest()
            return _print(c.send("approval.record", {"job_id": a.job, "expected_revision": job["revision"], "approver": a.approver,
                                                     "channel": "morc_chat", "evidence_hash": ev}))
        if a.cmd == "send":
            return _print(c.send(a.type, json.loads(a.payload)))
    except JobqError as e:
        _print(e.resp)
        sys.exit(2)


if __name__ == "__main__":
    main()
