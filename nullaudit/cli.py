"""Admin CLI.

  python3 -m nullaudit.cli keygen --out /etc/nullaudit/agent.key        (prints the public key)
  python3 -m nullaudit.cli enroll-sql --server-id main-vps --display "Main VPS" --os linux \\
          --pubkey <hex> --allowed-ip 100.93.224.4                       (prints SQL for John to run)
  python3 -m nullaudit.cli verify --sqlite /path.db | --dsn-file F [--checkpoint-pubkey HEX] [--record]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from nullaudit import chain, keys


def verify_store(store, checkpoint_pubkey: bytes | None = None, server_pubkeys: dict | None = None) -> dict:
    """Full verification: central chain, every server chain, entry signatures, latest checkpoint."""
    rows = store.chain_rows(1)
    central = chain.verify_central_chain(rows)
    by_server: dict[str, list] = {}
    for r in rows:
        if r["integrity"] == "chained":
            by_server.setdefault(r["server_id"], []).append(r)
    servers = {}
    for sid, rs in by_server.items():
        rs.sort(key=lambda r: r["server_seq"])
        res = chain.verify_server_chain(sid, rs)
        pub = (server_pubkeys or {}).get(sid) or (store.get_server(sid) or {}).get("agent_pubkey")
        if res["ok"] and pub:
            bad = [r["server_seq"] for r in rs if not keys.verify(pub, r["source_sig"], r["entry_hash"])]
            if bad:
                res = {"ok": False, "broken_at": bad[0], "reason": "bad source signature", "checked": len(rs)}
        servers[sid] = res
    cp = store.latest_checkpoint()
    cp_res = None
    if cp:
        from nullaudit.collector.checkpoint import verify_checkpoint
        sig_ok = verify_checkpoint({"body": cp["body"], "signature": bytes(cp["signature"]).hex()}, checkpoint_pubkey) \
            if checkpoint_pubkey else None
        body = json.loads(cp["body"])
        seq = body["central_seq"]
        match = next((r for r in rows if r["ingest_seq"] == seq), None)
        consistent = (seq == 0) or (match is not None and bytes(match["central_hash"]).hex() == body["central_hash"])
        cp_res = {"checkpoint_id": cp["checkpoint_id"], "central_seq": seq, "signature_ok": sig_ok,
                  "log_matches_checkpoint": consistent,
                  "truncated_since_checkpoint": bool(rows) and rows[-1]["ingest_seq"] < seq or (not rows and seq > 0)}
    ok = central["ok"] and all(s["ok"] for s in servers.values()) and (not cp_res or (
        cp_res["log_matches_checkpoint"] and cp_res["signature_ok"] is not False and not cp_res["truncated_since_checkpoint"]))
    return {"ok": ok, "summary": "chain ok" if ok else f"chain broken: {central.get('reason') or 'see servers'}",
            "central": central, "servers": servers, "checkpoint": cp_res}


def _sql_str(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def enroll_sql(server_id: str, display: str, os_family: str, pubkey_hex: str, ips: list[str],
               machine_id: str | None = None) -> str:
    if not re.match(r"^[a-z0-9][a-z0-9._-]{0,62}$", server_id) or len(bytes.fromhex(pubkey_hex)) != 32:
        raise ValueError("bad server id or public key")
    arr = "ARRAY[" + ",".join(_sql_str(i) for i in ips) + "]::inet[]" if ips else "'{}'::inet[]"
    return ("-- Enrolment is an admin action: run only with John's OK, as audit_owner:\n"
            "--   sudo -u postgres psql -d nullaudit -c \"SET ROLE audit_owner\" -f this.sql\n"
            "BEGIN;\nSET ROLE audit_owner;\n"
            f"INSERT INTO audit.servers(server_id, display_name, machine_id, os_family, agent_pubkey, allowed_ips, registered_by)\n"
            f"  VALUES ({_sql_str(server_id)}, {_sql_str(display)}, {_sql_str(machine_id) if machine_id else 'NULL'}, "
            f"{_sql_str(os_family)}, decode({_sql_str(pubkey_hex)}, 'hex'), {arr}, 'john');\n"
            f"INSERT INTO audit.server_status(server_id) VALUES ({_sql_str(server_id)});\nCOMMIT;\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="nullaudit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--out", required=True)
    e = sub.add_parser("enroll-sql")
    e.add_argument("--server-id", required=True)
    e.add_argument("--display", required=True)
    e.add_argument("--os", default="linux", choices=["linux", "windows", "android", "other"])
    e.add_argument("--pubkey", required=True)
    e.add_argument("--allowed-ip", action="append", default=[])
    e.add_argument("--machine-id")
    v = sub.add_parser("verify")
    v.add_argument("--sqlite")
    v.add_argument("--dsn-file")
    v.add_argument("--checkpoint-pubkey")
    v.add_argument("--record", action="store_true", help="record the result as an integrity.verify event")
    a = ap.parse_args(argv)
    if a.cmd == "keygen":
        key = keys.SigningKey.load_or_create(a.out)
        print(json.dumps({"public_key": key.public_bytes.hex(), "key_file": a.out}))
        return 0
    if a.cmd == "enroll-sql":
        print(enroll_sql(a.server_id, a.display, a.os, a.pubkey, a.allowed_ip, a.machine_id))
        return 0
    from nullaudit.collector.store import PostgresStore, SQLiteStore
    store = SQLiteStore(a.sqlite) if a.sqlite else PostgresStore(Path(a.dsn_file).read_text().strip())
    res = verify_store(store, bytes.fromhex(a.checkpoint_pubkey) if a.checkpoint_pubkey else None)
    print(json.dumps(res, indent=1, default=str))
    if a.record:
        from nullaudit.client import submit
        submit({"action": "integrity.verify", "actor_id": "system:verifier", "actor_kind": "system",
                "identity_source": "agent", "category": "audit_meta", "result": "ok" if res["ok"] else "failed",
                "summary": f"Verification: {res['summary']}",
                "details": {"verify": {"central": res["central"], "checkpoint": res["checkpoint"]}},
                "tags": [] if res["ok"] else ["tamper-suspected"]})
    return 0 if res["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
