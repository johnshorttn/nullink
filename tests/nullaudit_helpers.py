"""Shared fixtures for NullAudit tests: a SQLite central store, enrolled agents shipping
through the real Collector code path (LocalTransport), all in a temp dir."""
import tempfile
from pathlib import Path

from nullaudit.agent.core import Agent
from nullaudit.agent.spool import Spool
from nullaudit.collector.ingest import Collector, LocalTransport
from nullaudit.collector.store import SQLiteStore
from nullaudit.event import Roles
from nullaudit.keys import SigningKey

ROLES = {"actors": {"john": {"kind": "admin", "role": "administrator"},
                    "morc": {"kind": "editor", "role": "editor"},
                    "jinx": {"kind": "editor", "role": "editor"},
                    "forge": {"kind": "editor", "role": "editor"}},
         "tokens": {"tok-jinx-1": "jinx"}, "uids": {"1001": "morc"}}


class Env:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.store = SQLiteStore(str(self.dir / "central.db"))
        self.roles = Roles(ROLES)
        self.collector = Collector(self.store, self.roles)
        self.agents = {}

    def agent(self, server_id="main-vps", os_family="linux", ips=("127.0.0.1",), host_cfg=None) -> Agent:
        key = SigningKey.generate()
        self.store.register_server(server_id, server_id, os_family, key.public_bytes, list(ips))
        cfg = {"server_id": server_id, "hostname": f"{server_id}.test", "machine_id": f"mid-{server_id}",
               "tailscale_ip": "100.64.0.9", "public_ip": "203.0.113.5", "os": "Ubuntu", "os_version": "26.04",
               "provider": "InterServer", "provider_vm_id": "vps-test", **(host_cfg or {})}
        a = Agent(cfg, key, spool=Spool(str(self.dir / f"{server_id}.spool"), server_id, key),
                  transport=LocalTransport(self.collector, server_id), roles=self.roles)
        self.agents[server_id] = a
        return a

    def close(self):
        self.store.db.close()
        for a in self.agents.values():
            a.spool.db.close()
        self.tmp.cleanup()
