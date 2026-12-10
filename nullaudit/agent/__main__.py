"""python3 -m nullaudit.agent --config /etc/nullaudit/agent.json  (not started by any deploy)"""
from __future__ import annotations

import argparse
import json
import logging
import platform
from pathlib import Path

from nullaudit.agent.core import Agent, HttpTransport
from nullaudit.agent.sources import build_sources
from nullaudit.agent.spool import Spool
from nullaudit.event import Roles
from nullaudit.keys import SigningKey


def main(argv=None) -> None:  # pragma: no cover - process wiring
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    cfg = json.loads(Path(a.config).read_text())
    key = SigningKey.load(cfg["key_file"])
    if cfg.get("hmac_key_file"):
        cfg["_hmac_key"] = bytes.fromhex(Path(cfg["hmac_key_file"]).read_text().strip())
    roles = Roles(json.loads(Path(cfg["roles_file"]).read_text())) if cfg.get("roles_file") else Roles()
    spool = Spool(cfg["spool_path"], cfg["server_id"], key, int(cfg.get("spool_max_bytes", 256 << 20)))
    transport = HttpTransport(cfg["collector_url"], cfg["server_id"], key, cafile=cfg.get("collector_cafile"))
    agent = Agent(cfg, key, spool=spool, transport=transport, roles=roles)
    if platform.system() != "Windows" and cfg.get("socket_path"):
        from nullaudit.agent.socket_server import serve
        serve(agent, cfg["socket_path"], int(cfg.get("socket_mode", "660"), 8))
    agent.submit({"action": "agent.started", "actor_id": "system:agent", "actor_kind": "system",
                  "identity_source": "agent", "category": "health", "result": "info",
                  "summary": f"Audit agent started on {cfg['server_id']}."})
    agent.run_forever(build_sources(cfg.get("sources"), spool), heartbeat_sec=float(cfg.get("heartbeat_sec", 300)))


if __name__ == "__main__":  # pragma: no cover
    main()
