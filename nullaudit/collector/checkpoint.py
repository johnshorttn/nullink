"""Signed checkpoints and pluggable off-server sinks.

A checkpoint commits to the whole log state: {central_seq, central_hash, every server head,
created_at, key_id}, as JCS text signed with Ed25519 (a key separate from any DB credential).

Sinks (configurable; John 7:06 PM ET agreed to two off-server copies):
  local   - a directory on the VPS (default; works with no off-server copy at all)
  ssh     - scp to another host over Tailscale (configured default: nullwin1, 100.113.198.24)
  git     - commit to a local clone and push to a private GitHub repo (configured default)
  command - any program that reads the checkpoint JSON on stdin (object storage, email, ...)
Every successful copy is recorded in audit.checkpoint_witnesses. A failing sink never blocks
the others or the log; it is recorded as an audit event instead.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from nullaudit import chain, keys
from nullaudit.canon import canonicalize


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def make_checkpoint(store, key: keys.SigningKey, key_id: str) -> dict | None:
    seq, h = store.central_head()
    last = store.latest_checkpoint()
    if last and int(last["central_seq"]) == seq:
        return None  # nothing new
    body_obj = {"v": 1, "kind": "nullaudit-checkpoint", "created_at": _now(), "central_seq": seq,
                "central_hash": h.hex(), "server_heads": store.server_heads(), "key_id": key_id,
                "prev_checkpoint": ({"central_seq": int(last["central_seq"]), "central_hash": bytes(last["central_hash"]).hex()}
                                    if last else None)}
    body = canonicalize(body_obj)
    sig = key.sign(chain.CHECKPOINT_PREFIX + body.encode())
    cp = {"created_at": body_obj["created_at"], "central_seq": seq, "central_hash": h.hex(),
          "server_heads": body_obj["server_heads"], "body": body, "key_id": key_id, "signature": sig.hex()}
    cp["checkpoint_id"] = store.add_checkpoint(cp)
    return cp


def verify_checkpoint(cp: dict, pubkey: bytes) -> bool:
    return keys.verify(pubkey, bytes.fromhex(cp["signature"]) if isinstance(cp["signature"], str) else bytes(cp["signature"]),
                       chain.CHECKPOINT_PREFIX + cp["body"].encode())


def checkpoint_file(cp: dict) -> tuple[str, bytes]:
    name = f"checkpoint-{int(cp['central_seq']):012d}.json"
    data = json.dumps({"body": cp["body"], "signature": cp["signature"], "key_id": cp["key_id"]},
                      indent=1, sort_keys=True).encode() + b"\n"
    return name, data


class LocalDirSink:
    kind = "local"

    def __init__(self, path: str, witness_id: str = "local", **_):
        self.path = Path(path)
        self.witness_id = witness_id

    def push(self, cp: dict) -> str:
        self.path.mkdir(parents=True, exist_ok=True)
        name, data = checkpoint_file(cp)
        target = self.path / name
        if target.exists():
            if target.read_bytes() != data:
                raise RuntimeError(f"{target} exists with different content (refusing to overwrite)")
            return str(target)
        fd, tmp = tempfile.mkstemp(dir=self.path)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o640)
        os.replace(tmp, target)
        return str(target)


class SshSink:
    """scp the checkpoint to a witness account on another host over Tailscale.
    Default config: nullwin1 at 100.113.198.24 (MagicDNS name 'nullwin1' does not exist)."""
    kind = "ssh"

    def __init__(self, host: str, user: str, remote_dir: str, identity_file: str,
                 known_hosts: str, witness_id: str = "nullwin1", port: int = 22, runner=None, **_):
        self.host, self.user, self.remote_dir = host, user, remote_dir
        self.identity_file, self.known_hosts, self.port = identity_file, known_hosts, int(port)
        self.witness_id = witness_id
        self.runner = runner or (lambda argv: subprocess.run(argv, capture_output=True, text=True, timeout=60))

    def argv(self, local_file: str, name: str) -> list[str]:
        return ["scp", "-q", "-P", str(self.port), "-i", self.identity_file, "-o", "IdentitiesOnly=yes",
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={self.known_hosts}",
                local_file, f"{self.user}@{self.host}:{self.remote_dir.rstrip('/')}/{name}"]

    def push(self, cp: dict) -> str:
        name, data = checkpoint_file(cp)
        with tempfile.NamedTemporaryFile("wb", suffix=".json", delete=False) as f:
            f.write(data)
            tmp = f.name
        try:
            r = self.runner(self.argv(tmp, name))
            if getattr(r, "returncode", 1) != 0:
                raise RuntimeError(f"scp failed rc={getattr(r, 'returncode', '?')}")
        finally:
            os.unlink(tmp)
        return f"{self.host}:{self.remote_dir.rstrip('/')}/{name}"


class GitSink:
    """Commit each checkpoint into a local clone and push to a remote (a private GitHub repo).
    The remote URL and the deploy key/credential are configured on the server only."""
    kind = "git"

    def __init__(self, workdir: str, remote: str = "origin", branch: str = "main",
                 witness_id: str = "github", push: bool = True, ssh_command: str | None = None, **_):
        self.workdir = Path(workdir)
        self.remote, self.branch, self.witness_id, self.do_push = remote, branch, witness_id, push
        self.env = dict(os.environ)
        if ssh_command:
            self.env["GIT_SSH_COMMAND"] = ssh_command

    def _git(self, *args) -> str:
        r = subprocess.run(["git", "-C", str(self.workdir), *args], capture_output=True, text=True,
                           timeout=60, env=self.env)
        if r.returncode != 0:
            raise RuntimeError(f"git {args[0]} failed rc={r.returncode}")
        return r.stdout.strip()

    def push(self, cp: dict) -> str:
        name, data = checkpoint_file(cp)
        d = self.workdir / "checkpoints"
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_bytes(data)
        self._git("add", f"checkpoints/{name}")
        self._git("-c", "user.name=nullaudit", "-c", "user.email=nullaudit@localhost", "commit", "-q",
                  "-m", f"checkpoint {cp['central_seq']} {cp['central_hash'][:16]}")
        sha = self._git("rev-parse", "HEAD")
        if self.do_push:
            self._git("push", "-q", self.remote, f"HEAD:{self.branch}")  # never --force
        return sha


class CommandSink:
    kind = "command"

    def __init__(self, argv: list[str] | str, witness_id: str = "command", **_):
        self.argv = shlex.split(argv) if isinstance(argv, str) else list(argv)
        self.witness_id = witness_id

    def push(self, cp: dict) -> str:
        _, data = checkpoint_file(cp)
        r = subprocess.run(self.argv, input=data, capture_output=True, timeout=60)
        if r.returncode != 0:
            raise RuntimeError(f"command sink rc={r.returncode}")
        return (r.stdout or b"").decode(errors="replace").strip()[:200] or "ok"


SINKS = {"local": LocalDirSink, "ssh": SshSink, "git": GitSink, "command": CommandSink}


def build_sinks(cfg_list: list[dict]) -> list:
    out = []
    for c in cfg_list or []:
        if not c.get("enabled", True):
            continue
        c = dict(c)
        kind = c.pop("type")
        out.append(SINKS[kind](**c))
    return out


def publish(store, cp: dict, sinks: list, on_error=None) -> dict:
    results = {}
    for s in sinks:
        try:
            ref = s.push(cp)
            store.add_witness(cp["checkpoint_id"], s.witness_id, str(ref)[:300])
            results[s.witness_id] = {"ok": True, "ref": ref}
        except Exception as exc:
            results[s.witness_id] = {"ok": False, "error": str(exc)[:200]}
            if on_error:
                on_error(s.witness_id, str(exc)[:200])
    return results
