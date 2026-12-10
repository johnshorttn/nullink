"""Ed25519 keys (RFC 8032) for entry, batch and checkpoint signatures.

Private keys live in a 0600 file holding the 32-byte seed as hex. They are never
logged, never sent, and never stored in the database (only public keys are).
"""
from __future__ import annotations

import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class SigningKey:
    def __init__(self, priv: Ed25519PrivateKey):
        self._priv = priv

    @classmethod
    def generate(cls) -> "SigningKey":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "SigningKey":
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    @classmethod
    def load(cls, path: str | Path) -> "SigningKey":
        text = Path(path).read_text(encoding="ascii").strip()
        return cls.from_seed(bytes.fromhex(text))

    @classmethod
    def load_or_create(cls, path: str | Path) -> "SigningKey":
        p = Path(path)
        if p.exists():
            return cls.load(p)
        key = cls.generate()
        key.save(p)
        return key

    def save(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        seed = self._priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                        serialization.NoEncryption())
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, seed.hex().encode("ascii"))
        finally:
            os.close(fd)

    def sign(self, msg: bytes) -> bytes:
        return self._priv.sign(msg)

    @property
    def public_bytes(self) -> bytes:
        return self._priv.public_key().public_bytes(serialization.Encoding.Raw,
                                                    serialization.PublicFormat.Raw)


def verify(pub: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes(pub)).verify(bytes(sig), msg)
        return True
    except (InvalidSignature, ValueError):
        return False
