"""Host envelope attached to every entry (hashed with it, so server details are tamper-evident).

Fields: server_id, hostname, machine_id, os, os_version, kernel, tailscale_ip, public_ip,
provider, provider_vm_id, role_tags, agent_version. Static values come from the agent
config (John-approved at enrolment); the rest are discovered locally with read-only calls.
"""
from __future__ import annotations

import platform
import shutil
import socket
import subprocess
import time
from pathlib import Path

from nullaudit import VERSION

_CACHE: dict = {}
_CACHE_TTL = 600


def _machine_id() -> str | None:
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            v = Path(p).read_text().strip()
            if v:
                return v
        except OSError:
            pass
    if platform.system() == "Windows":
        try:
            import winreg  # type: ignore
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as k:
                return str(winreg.QueryValueEx(k, "MachineGuid")[0])
        except Exception:
            return None
    return None


def _os_release() -> tuple[str, str | None]:
    try:
        data = {}
        for line in Path("/etc/os-release").read_text().splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                data[k] = v.strip().strip('"')
        return data.get("NAME", platform.system()), data.get("VERSION_ID")
    except OSError:
        return platform.system(), platform.version()


def _tailscale_ip() -> str | None:
    exe = shutil.which("tailscale")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "ip", "-4"], capture_output=True, text=True, timeout=5)
        ip = (out.stdout or "").strip().splitlines()
        return ip[0] if ip else None
    except (OSError, subprocess.SubprocessError):
        return None


def host_envelope(cfg: dict) -> dict:
    """cfg keys: server_id, display_name, public_ip, tailscale_ip, provider, provider_vm_id, role_tags."""
    key = cfg.get("server_id")
    hit = _CACHE.get(key)
    if hit and time.time() - hit[0] < _CACHE_TTL:
        return dict(hit[1])
    os_name, os_ver = _os_release()
    env = {
        "server_id": cfg["server_id"],
        "hostname": cfg.get("hostname") or socket.gethostname(),
        "machine_id": cfg.get("machine_id") or _machine_id(),
        "os": cfg.get("os") or os_name,
        "os_version": cfg.get("os_version") or os_ver,
        "kernel": platform.release(),
        "tailscale_ip": cfg.get("tailscale_ip") or _tailscale_ip(),
        "public_ip": cfg.get("public_ip"),
        "provider": cfg.get("provider"),
        "provider_vm_id": cfg.get("provider_vm_id"),
        "role_tags": list(cfg.get("role_tags") or []),
        "agent": "nullaudit-agent",
        "agent_version": VERSION,
    }
    env = {k: v for k, v in env.items() if v not in (None, "", [])}
    _CACHE[key] = (time.time(), env)
    return dict(env)
