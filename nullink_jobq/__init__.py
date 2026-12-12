"""Nullink job queue: persistent job queue, versioned role bindings, Ed25519-authenticated event
routing and wake adapters. Production runs as nullink-jobq.service on Postgres (see docs/JOBQ.md)."""
from .errors import *            # noqa
from .util import Clock, FakeClock, sha, canon
from .store import Store
from .identity import (Actor, SYSTEM, Keyring, Principals, Authenticator, make_envelope, sign_envelope)
from .roles import Roles
from .queue import Queue, Config
from .events import Router
from .wake import (AdapterRegistry, WakeService, CallbackAdapter, SendResult, WakeMessage,
                   VERIFIED, PARTIAL, UNVERIFIED, UNSUPPORTED, CATALOG)


class System:
    """Convenience wiring used by the tests and the demo."""

    def __init__(self, path=":memory:", clock=None, cfg=None, search_path=None):
        self.clock = clock or FakeClock()
        self.store = Store(path, self.clock, search_path=search_path)
        self.keyring = Keyring()
        self.principals = Principals(self.store, self.keyring)
        self.roles = Roles(self.store, self.principals)
        self.queue = Queue(self.store, self.roles, self.principals, cfg)
        self.auth = Authenticator(self.store, self.keyring)
        self.router = Router(self.store, self.auth, self.queue, self.roles, self.principals)
        self.registry = AdapterRegistry()
        self.wake = WakeService(self.store, self.registry)
        self.router.after_commit = [self.queue.dispatch, self.wake.flush]
        self._n = 0

    def add(self, id_, kind, key=None, **kw):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = key or Ed25519PrivateKey.generate()
        self.principals.register(SYSTEM, id_, kind, id_, key, **kw)
        return Actor(id_, kind, "internal")

    def send(self, sender, type_, payload, event_id=None, ts=None, nonce=None, key=None):
        self._n += 1
        env = make_envelope(key or self.keyring.get(sender), sender, type_, payload,
                            event_id or f"e{self._n}", ts if ts is not None else self.clock.now(), nonce or f"n{self._n}")
        return self.router.handle(env)
