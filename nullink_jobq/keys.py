"""Ed25519 signing keys for queue principals: generate, store owner-only, load, fingerprint.

Private keys are written once, 0600, by an owner-only directory and never printed. Only the
public key and its fingerprint are shared (database, NullVault record, logs).
"""
from __future__ import annotations

import base64
import os

from .identity import fingerprint, public_raw


def generate():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.generate()


def save_private(key, path, uid=None, gid=None):
    """Write a new private key (PKCS8 PEM, unencrypted) with mode 0400. Refuses to overwrite."""
    from cryptography.hazmat.primitives import serialization as ser
    data = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    try:
        os.write(fd, data)
        if uid is not None or gid is not None:
            os.fchown(fd, -1 if uid is None else uid, -1 if gid is None else gid)
    finally:
        os.close(fd)
    return path


def load_private(path):
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    st = os.stat(path)
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    under_systemd_creds = bool(cred_dir) and os.path.realpath(path).startswith(os.path.realpath(cred_dir) + os.sep)
    if st.st_mode & 0o077 and not under_systemd_creds:     # systemd credentials are already private to the unit
        raise PermissionError(f"private key {path} is readable by group/others; refusing to use it")
    with open(path, "rb") as f:
        key = ser.load_pem_private_key(f.read(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("not an Ed25519 key")
    return key


def public_b64(key) -> str:
    return base64.b64encode(public_raw(key)).decode()


def save_public(key, path):
    with open(path, "w") as f:
        f.write(f"ed25519 {public_b64(key)} {fingerprint(key)}\n")
    os.chmod(path, 0o644)
    return path


def load_public(path) -> bytes:
    with open(path) as f:
        parts = f.read().split()
    if len(parts) < 2 or parts[0] != "ed25519":
        raise ValueError("bad public key file")
    raw = base64.b64decode(parts[1], validate=True)
    if len(raw) != 32:
        raise ValueError("bad public key length")
    return raw
