"""Admin CLI.

  python3 -m nullaudit.cli keygen --out /etc/nullaudit/agent.key        (prints the public key)
  python3 -m nullaudit.cli enroll-sql --server-id main-vps --display "Main VPS" --os linux \\
          --pubkey <hex> --allowed-ip 100.93.224.4                       (prints SQL for John to run)
  python3 -m nullaudit.cli verify --sqlite /path.db | --dsn-file F --checkpoint-pubkey HEX|FILE
          [--witness-checkpoint FILE] [--allow-unverified-checkpoint] [--record]
          exit 0 = verified, 2 = broken, 3 = chain intact but no checkpoint could be verified
  sudo python3 -m nullaudit.cli authorize-chain-break --server-id main-vps --seq N --expected-prev HEX \\
          --actual-prev HEX --entry-hash HEX --reason "..." [--spool /var/lib/nullaudit-agent/spool.sqlite3]
                                                                         (root only; one-shot; see collector/breaks.py)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from nullaudit import chain, keys


def verify_store(store, checkpoint_pubkey: bytes | None = None, server_pubkeys: dict | None = None,
                 collector_id: str = "collector", collector_pubkey: bytes | None = None,
                 witness: dict | None = None) -> dict:
    """Full verification: central chain, displayed columns, every server chain, entry signatures, latest
    checkpoint and, when given, an off-server witness copy of a checkpoint ({"body", "signature"}).

    "ok" means nothing is broken. "checkpoint_state" says whether a signed checkpoint backs that up:
    "verified", "failed" or "unverified: <why>"; callers must not treat unverified as proof. Checkpoints
    are stored before they are copied out, so a witness newer than the stored ones proves removal.

    A server-chain link break passes only when (1) a TRUSTED collector public key is given,
    (2) the collector's own chain verifies, and (3) it holds an integrity.chain_break
    acknowledgment for exactly that break whose signature verifies under the trusted key and
    whose ingest_seq is lower than the broken entry's. Such breaks are reported as "degraded
    but accounted for". Without a trusted key, acknowledgments are not honoured (fail closed).
    An acknowledgment whose target entry is not stored yet is "acknowledged but not yet ingested"."""
    from nullaudit.collector.breaks import ack_shaped_count, recorded_breaks

    cp = store.latest_checkpoint()  # before the rows: one written meanwhile would look like a truncated log
    rows = store.chain_rows(1)
    central = chain.verify_central_chain(rows)
    columns = store.check_columns(rows[0]["ingest_seq"], rows[-1]["ingest_seq"]) if rows else \
        {"ok": True, "checked": 0, "broken_at": None, "fields": [], "reason": None}
    by_server: dict[str, list] = {}
    for r in rows:
        if r["integrity"] == "chained":
            by_server.setdefault(r["server_id"], []).append(r)

    def _verify(sid, rs, acknowledged=None):
        rs.sort(key=lambda r: r["server_seq"])
        res = chain.verify_server_chain(sid, rs, acknowledged=acknowledged)
        pub = (server_pubkeys or {}).get(sid) or (store.get_server(sid) or {}).get("agent_pubkey")
        if res["ok"] and pub:
            bad = [r["server_seq"] for r in rs if not keys.verify(pub, r["source_sig"], r["entry_hash"])]
            if bad:
                res = {"ok": False, "broken_at": bad[0], "reason": "bad source signature", "checked": len(rs),
                       "acknowledged_breaks": []}
        return res

    servers = {}
    acks: dict[str, dict] = {}
    recs: list[dict] = []
    crows = by_server.get(collector_id, [])
    shaped = ack_shaped_count(crows, collector_id)
    notes = []
    if crows:
        servers[collector_id] = _verify(collector_id, crows)
        if servers[collector_id]["ok"] and collector_pubkey:
            recs = recorded_breaks(crows, collector_id, collector_pubkey)
            for b in recs:
                acks.setdefault(b["server_id"], {})[b["seq"]] = b
        if shaped and not collector_pubkey:
            notes.append(f"{shaped} acknowledgment(s) not honoured: no trusted collector public key given")
        elif shaped > len(recs):
            notes.append(f"{shaped - len(recs)} acknowledgment(s) not honoured: bad signature, duplicate or malformed")
    for sid, rs in by_server.items():
        if sid != collector_id:
            servers[sid] = _verify(sid, rs, acks.get(sid))
    acknowledged = [{"server_id": sid, **b} for sid, s in servers.items() for b in s.get("acknowledged_breaks", [])]
    pending = []
    for b in recs:
        stored = by_server.get(b["server_id"], [])
        if not any(r["server_seq"] == b["seq"] for r in stored):
            pending.append({"server_id": b["server_id"], "seq": b["seq"], "ack_ingest_seq": b["ack_ingest_seq"],
                            "auth_id": b.get("auth_id"), "status": "acknowledged but not yet ingested"})
    from nullaudit.collector.checkpoint import verify_checkpoint

    def _check_cp(body_text: str, signature) -> dict:
        seq = sig_ok = None
        consistent = False
        try:
            if checkpoint_pubkey:
                sig_ok = verify_checkpoint({"body": body_text, "signature": signature}, checkpoint_pubkey)
            body = json.loads(body_text)
            seq = int(body["central_seq"])
            match = next((r for r in rows if r["ingest_seq"] == seq), None)
            consistent = seq == 0 or (match is not None and bytes(match["central_hash"]).hex() == body["central_hash"])
        except (AttributeError, KeyError, TypeError, ValueError):
            sig_ok = False
        last = rows[-1]["ingest_seq"] if rows else 0
        return {"central_seq": seq, "signature_ok": sig_ok, "log_matches_checkpoint": consistent,
                "truncated_since_checkpoint": seq is not None and last < seq}

    def _cp_ok(res: dict) -> bool:
        return res["log_matches_checkpoint"] and res["signature_ok"] is not False and not res["truncated_since_checkpoint"]

    cp_res = {"checkpoint_id": cp["checkpoint_id"], **_check_cp(cp["body"], bytes(cp["signature"]))} if cp else None
    wit_res = None
    if witness is not None:
        wit_res = _check_cp(witness.get("body"), witness.get("signature"))
        wit_res["stored_checkpoints_missing"] = wit_res["central_seq"] is not None and (
            cp_res is None or (cp_res["central_seq"] or 0) < wit_res["central_seq"])
    else:
        notes.append("no off-server witness checkpoint given: removing the newest entries together with their"
                     " checkpoints would not be detected")
    cp_reason = None
    if cp_res and not _cp_ok(cp_res):
        cp_reason = "stored checkpoint does not match the log"
    elif wit_res and not _cp_ok(wit_res):
        cp_reason = "witness checkpoint does not match the log"
    elif wit_res and wit_res["stored_checkpoints_missing"]:
        cp_reason = "stored checkpoints were removed (the witness copy is newer)"
    if cp_reason:
        cp_state = "failed"
    elif not checkpoint_pubkey:
        cp_state = "unverified: no trusted checkpoint public key given"
    elif not cp_res and not wit_res:
        cp_state = "unverified: no checkpoint stored"
    else:
        cp_state = "verified"
    ok = central["ok"] and columns["ok"] and all(s["ok"] for s in servers.values()) and not cp_reason
    if ok:
        summary = "chain ok"
        if acknowledged:
            n = len(acknowledged)
            summary += f", degraded but accounted for ({n} acknowledged break{'s' if n != 1 else ''})"
        if pending:
            summary += f"; {len(pending)} acknowledged but not yet ingested"
        if cp_state != "verified":
            summary += f"; checkpoint {cp_state}"
    else:
        server_bad = "see servers" if not all(s["ok"] for s in servers.values()) else None
        summary = f"chain broken: {central.get('reason') or columns['reason'] or server_bad or cp_reason}"
    return {"ok": ok, "degraded": bool(acknowledged), "summary": summary, "central": central, "columns": columns,
            "servers": servers, "checkpoint": cp_res, "witness_checkpoint": wit_res, "checkpoint_state": cp_state,
            "acknowledged_breaks": acknowledged, "acknowledged_not_ingested": pending,
            "collector_key": "trusted key given" if collector_pubkey else "missing", "notes": notes}


def spool_break(spool_path: str, seq: int) -> dict:
    """Read-only: the link at seq in an agent spool (expected prev, actual prev, entry hash)."""
    import sqlite3
    con = sqlite3.connect(f"file:{spool_path}?mode=ro", uri=True)
    try:
        rows = {int(r[0]): (bytes(r[1]), bytes(r[2])) for r in con.execute(
            "SELECT server_seq, prev_hash, entry_hash FROM outbox WHERE server_seq IN (?, ?)", (seq - 1, seq))}
    finally:
        con.close()
    if seq not in rows or seq - 1 not in rows:
        raise SystemExit(f"spool does not hold seq {seq - 1} and {seq}")
    return {"expected_prev_hash": rows[seq - 1][1].hex(), "actual_prev_hash": rows[seq][0].hex(),
            "entry_hash": rows[seq][1].hex()}


def _pubkey_arg(v: str | None) -> bytes | None:
    if not v:
        return None
    if re.fullmatch(r"[0-9a-fA-F]{64}", v.strip()):
        return bytes.fromhex(v.strip())
    return bytes.fromhex(Path(v).read_text().strip())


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
    v.add_argument("--checkpoint-pubkey", help="trusted checkpoint public key (hex or file)")
    v.add_argument("--witness-checkpoint", help="checkpoint-*.json copied from an off-server witness (nullwin1, GitHub)")
    v.add_argument("--allow-unverified-checkpoint", action="store_true",
                   help="exit 0 even when no checkpoint could be verified")
    v.add_argument("--record", action="store_true", help="record the result as an integrity.verify event")
    v.add_argument("--collector-id", default="collector")
    v.add_argument("--collector-pubkey", help="trusted collector public key (hex or file, e.g. /etc/nullaudit/collector.pub);"
                   " required for acknowledged chain breaks to count")
    b = sub.add_parser("authorize-chain-break", help="root only: allow one recorded, acknowledged chain break")
    b.add_argument("--server-id", required=True)
    b.add_argument("--seq", type=int, required=True)
    b.add_argument("--expected-prev", required=True)
    b.add_argument("--actual-prev", required=True)
    b.add_argument("--entry-hash", required=True)
    b.add_argument("--reason", required=True)
    b.add_argument("--spool", help="agent spool to cross-check the hashes against (read-only)")
    b.add_argument("--dir", default=None)
    b.add_argument("--ttl-minutes", type=int, default=60)
    b.add_argument("--no-db", action="store_true", help="skip the audit.chain_break_authorizations row (SQLite only)")
    b.add_argument("--owner-dsn-file", help="superuser/owner DSN file (default: runuser -u postgres psql)")
    ra = sub.add_parser("record-chain-break-authority",
                        help="root only: record an existing authorization file's authority row in Postgres")
    ra.add_argument("--file", required=True)
    ra.add_argument("--owner-dsn-file")
    a = ap.parse_args(argv)
    if a.cmd == "authorize-chain-break":
        from nullaudit.collector import breaks
        if a.spool:
            found = spool_break(a.spool, a.seq)
            given = {"expected_prev_hash": a.expected_prev, "actual_prev_hash": a.actual_prev, "entry_hash": a.entry_hash}
            if found != given:
                print(json.dumps({"error": "hashes do not match the spool", "spool": found}), file=sys.stderr)
                return 2
        d = a.dir or breaks.DEFAULT_AUTH_DIR
        try:
            doc = breaks.write_authorization(d, a.server_id, a.seq, a.expected_prev,
                                             a.actual_prev, a.entry_hash, a.reason, ttl_minutes=a.ttl_minutes)
        except (breaks.AuthorizationError, FileExistsError) as exc:
            print(json.dumps({"error": str(exc) or type(exc).__name__}), file=sys.stderr)
            return 2
        if not a.no_db:
            try:
                breaks.record_authority(doc, owner_dsn=Path(a.owner_dsn_file).read_text().strip() if a.owner_dsn_file else None)
            except Exception as exc:  # no authority row -> remove the file so nothing half-authorized remains
                breaks.auth_path(d, a.server_id, a.seq).unlink()
                print(json.dumps({"error": f"authority row not recorded: {type(exc).__name__}"}), file=sys.stderr)
                return 2
        print(json.dumps(doc, indent=1))
        return 0
    if a.cmd == "record-chain-break-authority":
        import os as _os
        from nullaudit.collector import breaks
        if _os.geteuid() != 0:
            print(json.dumps({"error": "must run as root"}), file=sys.stderr)
            return 2
        doc = json.loads(Path(a.file).read_text())
        try:
            breaks.validate_document(doc, check_expiry=False)
            breaks.record_authority(doc, owner_dsn=Path(a.owner_dsn_file).read_text().strip() if a.owner_dsn_file else None)
        except Exception as exc:
            print(json.dumps({"error": f"{type(exc).__name__}: {str(exc)[:200]}"}), file=sys.stderr)
            return 2
        print(json.dumps({"recorded": doc["auth_id"], "server_id": doc["server_id"], "seq": doc["seq"]}))
        return 0
    if a.cmd == "keygen":
        key = keys.SigningKey.load_or_create(a.out)
        print(json.dumps({"public_key": key.public_bytes.hex(), "key_file": a.out}))
        return 0
    if a.cmd == "enroll-sql":
        print(enroll_sql(a.server_id, a.display, a.os, a.pubkey, a.allowed_ip, a.machine_id))
        return 0
    from nullaudit.collector.store import PostgresStore, SQLiteStore
    witness = None
    if a.witness_checkpoint:
        try:
            witness = json.loads(Path(a.witness_checkpoint).read_text())
            if not isinstance(witness, dict):
                raise ValueError("not a checkpoint file")
        except (OSError, ValueError) as exc:
            print(json.dumps({"error": f"cannot read the witness checkpoint: {type(exc).__name__}"}), file=sys.stderr)
            return 2
    store = SQLiteStore(a.sqlite) if a.sqlite else PostgresStore(Path(a.dsn_file).read_text().strip())
    res = verify_store(store, _pubkey_arg(a.checkpoint_pubkey), collector_id=a.collector_id,
                       collector_pubkey=_pubkey_arg(a.collector_pubkey), witness=witness)
    unverified = res["ok"] and res["checkpoint_state"] != "verified" and not a.allow_unverified_checkpoint
    print(json.dumps(res, indent=1, default=str))
    if a.record:
        from nullaudit.client import submit
        submit({"action": "integrity.verify", "actor_id": "system:verifier", "actor_kind": "system",
                "identity_source": "agent", "category": "audit_meta", "result": "failed" if not res["ok"] else "unknown" if unverified else "ok",
                "summary": f"Verification: {res['summary']}",
                "details": {"verify": {"central": res["central"], "checkpoint": res["checkpoint"],
                                       "checkpoint_state": res["checkpoint_state"]}},
                "tags": [] if res["ok"] else ["tamper-suspected"]})
    return 2 if not res["ok"] else 3 if unverified else 0


if __name__ == "__main__":
    sys.exit(main())
