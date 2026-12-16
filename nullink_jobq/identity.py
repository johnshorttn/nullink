import base64
import hashlib
import json
from dataclasses import dataclass

from .errors import AuthError, PermissionDenied, ValidationError
from .util import canon, sha, clean_text


@dataclass(frozen=True)
class Actor:
    """A verified identity. Only Authenticator (signed event) or the internal SYSTEM constant
    produce one; every Queue/Roles method takes an Actor, never a bare string."""
    id: str
    kind: str            # admin | bot | system
    identity_source: str  # signed_event | internal


SYSTEM = Actor("system:orchestrator", "system", "internal")

ENVELOPE_FIELDS = ("event_id", "sender", "type", "ts", "nonce", "payload")


DOMAIN = b"nullink-jobq/v1\n"   # signature domain separation


def _ed():
    from cryptography.hazmat.primitives.asymmetric import ed25519
    return ed25519


def public_raw(key) -> bytes:
    """Raw 32-byte Ed25519 public key from a private key object, a public key object or raw bytes."""
    from cryptography.hazmat.primitives import serialization as ser
    ed = _ed()
    if isinstance(key, ed.Ed25519PrivateKey):
        key = key.public_key()
    if isinstance(key, ed.Ed25519PublicKey):
        return key.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    if isinstance(key, (bytes, bytearray)) and len(key) == 32:
        return bytes(key)
    raise ValidationError("an Ed25519 key is required")


def fingerprint(key) -> str:
    """OpenSSH-style fingerprint of the PUBLIC key: SHA256:<base64 without padding>."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(public_raw(key)).digest()).decode().rstrip("=")


def _body(env) -> bytes:
    return DOMAIN + canon({k: env[k] for k in ENVELOPE_FIELDS}).encode()


def sign_envelope(private_key, env: dict) -> str:
    """Ed25519 signature over the whole envelope except sig (base64)."""
    if not isinstance(private_key, _ed().Ed25519PrivateKey):
        # a non-key (e.g. a forged byte string in a test) produces a signature that never verifies
        return base64.b64encode(hashlib.sha512(bytes(private_key or b"") + _body(env)).digest()).decode()
    return base64.b64encode(private_key.sign(_body(env))).decode()


def verify_envelope(pub_b64: str, env: dict) -> bool:
    from cryptography.exceptions import InvalidSignature
    try:
        pub = _ed().Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64, validate=True))
        sig = base64.b64decode(env["sig"], validate=True)
        pub.verify(sig, _body(env))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def make_envelope(key, sender: str, type_: str, payload: dict, event_id: str, ts: float, nonce: str) -> dict:
    env = {"event_id": event_id, "sender": sender, "type": type_, "ts": ts, "nonce": nonce, "payload": payload}
    env["sig"] = sign_envelope(key, env)
    return env


class Keyring:
    """Private signing keys held by THIS process (tests, or an adapter that signs for its own bot).
    The queue service itself never needs a private key: it verifies with the public keys stored in
    the principals table. In production each private key is an owner-only file (systemd
    LoadCredential or the bot user's ~/.config), and only its fingerprint/location is recorded."""

    def __init__(self, keys=None):
        self._keys = dict(keys or {})

    def get(self, principal_id):
        return self._keys.get(principal_id)

    def set(self, principal_id, key):
        self._keys[principal_id] = key


class Principals:
    def __init__(self, store, keyring: Keyring):
        self.store = store
        self.keyring = keyring
        self.on_revoke = None  # hook set by Queue: revoke leases of a suspended/revoked principal

    def register(self, actor, id_, kind, display, key=None, key_label="", may_record_approval=False):
        """Bootstrap/admin operation. actor must be SYSTEM (bootstrap) or an admin.
        key: an Ed25519 private key (kept in this process's keyring, tests) or public key / raw bytes.
        may_record_approval: only for the bot that records John's chat approvals (Morc)."""
        if actor.kind not in ("admin", "system"):
            raise PermissionDenied("only an admin can register principals")
        if kind == "admin" and actor.kind != "system" and actor.kind != "admin":
            raise PermissionDenied("admin principals are created by bootstrap/admin only")
        clean_text(id_, "id", 64)
        clean_text(display, "display", 80)
        with self.store.tx() as c:
            if may_record_approval and kind != "bot":
                raise ValidationError("only a bot principal can be an approval recorder")
            pub = base64.b64encode(public_raw(key)).decode() if key is not None else None
            clean_text(key_label or "", "key_label", 120)
            c.execute("INSERT INTO principals(id,kind,display,key_fp,pubkey,key_label,may_record_approval,created_at) VALUES(?,?,?,?,?,?,?,?)",
                      (id_, kind, display, fingerprint(key) if key is not None else None, pub, key_label or "",
                       int(bool(may_record_approval)), self.store.now()))
            if key is not None and isinstance(key, _ed().Ed25519PrivateKey):
                self.keyring.set(id_, key)
            self.store.audit.add(actor.id, "principal.register", target=id_,
                                 detail={"kind": kind, "fp": fingerprint(key) if key is not None else None,
                                         "recorder": bool(may_record_approval)},
                                 actor_kind=actor.kind, identity_source=actor.identity_source)

    def set_key(self, actor, id_, key, key_label=""):
        """Admin/bootstrap: install or rotate a principal's PUBLIC key. Old signatures stop verifying."""
        if actor.kind not in ("admin", "system"):
            raise PermissionDenied("only the administrator can change keys")
        clean_text(key_label or "", "key_label", 120)
        with self.store.tx() as c:
            if self.get(id_) is None:
                raise ValidationError("unknown principal")
            c.execute("UPDATE principals SET pubkey=?, key_fp=?, key_label=? WHERE id=?",
                      (base64.b64encode(public_raw(key)).decode(), fingerprint(key), key_label or "", id_))
            self.store.audit.add(actor.id, "principal.key", target=id_, detail={"fp": fingerprint(key), "label": key_label},
                                 actor_kind=actor.kind, identity_source=actor.identity_source)
            return {"principal": id_, "fp": fingerprint(key)}

    def get(self, id_):
        return self.store.one("SELECT * FROM principals WHERE id=?", (id_,))

    def set_status(self, actor, id_, status, reason=""):
        if actor.kind != "admin" and actor.kind != "system":
            raise PermissionDenied("only the administrator can suspend or revoke a principal")
        if status not in ("active", "suspended", "revoked"):
            raise ValidationError("bad status")
        with self.store.tx() as c:
            p = self.get(id_)
            if p is None:
                raise ValidationError("unknown principal")
            if p["status"] == "revoked" and status != "revoked":
                raise PermissionDenied("a revoked principal cannot be reactivated; register a new one")
            c.execute("UPDATE principals SET status=? WHERE id=?", (status, id_))
            if status != "active" and self.on_revoke:
                self.on_revoke(c, id_, f"principal_{status}")
            self.store.audit.add(actor.id, "principal.status", target=id_, reason=reason,
                                 detail={"status": status}, actor_kind=actor.kind,
                                 identity_source=actor.identity_source)

    def set_availability(self, actor, id_, availability, until=None):
        """A bot may report its own availability (e.g. plan limit). Only the admin may set another's."""
        if availability not in ("available", "limited", "offline"):
            raise ValidationError("bad availability")
        if actor.id != id_ and actor.kind not in ("admin", "system"):
            raise PermissionDenied("cannot change another principal's availability")
        with self.store.tx() as c:
            if self.get(id_) is None:
                raise ValidationError("unknown principal")
            c.execute("UPDATE principals SET availability=?, avail_until=? WHERE id=?", (availability, until, id_))
            self.store.audit.add(actor.id, "principal.availability", target=id_,
                                 detail={"availability": availability, "until": until},
                                 actor_kind=actor.kind, identity_source=actor.identity_source)

    def effective_availability(self, row, now):
        if row["status"] != "active":
            return "offline"
        if row["availability"] != "available" and row["avail_until"] is not None and now >= row["avail_until"]:
            return "available"
        return row["availability"]


# ---- event payload schemas: strict allow-lists (unknown fields are rejected) ----
# code: s=str i=int n=number b=bool l=list[str]; trailing ? = optional
SCHEMAS = {
    "inbox.list": {},
    "delivery.ack": {"delivery_id": "i"},
    "job.heartbeat": {"job_id": "s", "epoch": "i", "lease_token": "s", "activity": "s?"},
    "job.complete": {"job_id": "s", "epoch": "i", "lease_token": "s", "completion_key": "s", "status": "s",
                     "result_hash": "s", "artifact_ref": "s?", "summary": "s?", "retryable": "b?"},
    "job.limit": {"job_id": "s", "epoch": "i", "lease_token": "s", "retry_at": "n?", "note_hash": "s?"},
    "job.enqueue": {"job_id": "s", "project": "s", "module": "s?", "title": "s", "prompt_hash": "s",
                    "spec_ref": "s?", "deps": "l?", "requires_approval": "b?", "requires_review": "b?",
                    "assigned_worker": "s?", "priority": "i?", "lock_key": "s?", "max_attempts": "i?"},
    "job.add_dep": {"job_id": "s", "depends_on": "s", "expected_revision": "i"},
    "job.update": {"job_id": "s", "expected_revision": "i", "title": "s?", "prompt_hash": "s?",
                   "priority": "i?", "assigned_worker": "s?"},
    "job.approve": {"job_id": "s", "expected_revision": "i"},
    "job.cancel": {"job_id": "s", "expected_revision": "i", "reason": "s"},
    "job.pause": {"job_id": "s", "expected_revision": "i", "reason": "s"},
    "job.resume": {"job_id": "s", "expected_revision": "i"},
    "job.requeue": {"job_id": "s", "expected_revision": "i", "reason": "s"},
    "job.handoff": {"job_id": "s", "expected_revision": "i", "to": "s", "reason": "s", "note_hash": "s?"},
    "job.quarantine": {"job_id": "s", "expected_revision": "i", "reason": "s"},
    "job.release_quarantine": {"job_id": "s", "expected_revision": "i", "reason": "s"},
    "review.submit": {"job_id": "s", "expected_revision": "i", "verdict": "s", "note_hash": "s?"},
    "queue.pause": {"scope": "s", "value": "s?", "expected_version": "i"},
    "queue.resume": {"scope": "s", "value": "s?", "expected_version": "i"},
    "queue.stop": {"scope": "s", "value": "s?", "expected_version": "i", "reason": "s"},
    "role.bind": {"project": "s", "scope_kind": "s", "scope_value": "s?", "role": "s", "principal": "s",
                  "expected_version": "i", "reason": "s"},
    "role.revoke": {"project": "s", "scope_kind": "s", "scope_value": "s?", "role": "s",
                    "expected_version": "i", "reason": "s"},
    "role.handoff": {"project": "s", "scope_kind": "s", "scope_value": "s?", "role": "s", "from": "s",
                     "to": "s", "expected_version": "i", "reason": "s"},
    "principal.availability": {"principal": "s", "availability": "s", "until": "n?"},
    # John's approval given in Morc's chat, recorded by Morc (the only principal allowed to record)
    "approval.record": {"job_id": "s", "expected_revision": "i", "approver": "s", "channel": "s", "evidence_hash": "s"},
    "job.get": {"job_id": "s"},
    "inbox.subscribe": {},
    # lead submission (op "submit" / "job_status" on the socket; the prompt travels beside the
    # envelope and is bound to it by prompt_hash)
    "job.submit": {"project": "s", "worker": "s", "prompt_hash": "s", "request_key": "s"},
    "job.status": {"job_id": "s"},
}
MAX_PAYLOAD_BYTES = 8192
MAX_STR = 400


def validate_payload(type_, payload):
    if type_ not in SCHEMAS:
        raise ValidationError(f"unknown event type {type_}")
    if not isinstance(payload, dict):
        raise ValidationError("payload must be an object")
    if len(canon(payload)) > MAX_PAYLOAD_BYTES:
        raise ValidationError("payload too large")
    spec = SCHEMAS[type_]
    extra = set(payload) - set(spec)
    if extra:
        raise ValidationError(f"unknown payload fields: {sorted(extra)}")
    out = {}
    for name, code in spec.items():
        optional = code.endswith("?")
        code = code.rstrip("?")
        if name not in payload:
            if not optional:
                raise ValidationError(f"missing field {name}")
            continue
        v = payload[name]
        if code == "s":
            if name == "lease_token":
                out[name] = _token(v)
            elif name.endswith("_hash"):
                out[name] = _hash(v, name)
            else:
                out[name] = clean_text(v, name, MAX_STR)
        elif code == "i":
            if isinstance(v, bool) or not isinstance(v, int):
                raise ValidationError(f"{name} must be an integer")
            out[name] = v
        elif code == "n":
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValidationError(f"{name} must be a number")
            out[name] = float(v)
        elif code == "b":
            if not isinstance(v, bool):
                raise ValidationError(f"{name} must be a boolean")
            out[name] = v
        elif code == "l":
            if not isinstance(v, list) or len(v) > 50:
                raise ValidationError(f"{name} must be a short list")
            out[name] = [clean_text(x, name, 64) for x in v]
    return out


def _hash(v, name):
    if not isinstance(v, str) or len(v) != 64 or any(ch not in "0123456789abcdef" for ch in v):
        raise ValidationError(f"{name} must be a lowercase sha256 hex digest")
    return v


def _token(v):
    if not isinstance(v, str) or not (16 <= len(v) <= 128) or not v.isalnum():
        raise ValidationError("lease_token malformed")
    return v


class Authenticator:
    """Verifies a signed envelope and returns an Actor. Does not itself dedupe (Router does,
    in the same transaction as the handler)."""

    def __init__(self, store, keyring, window=300.0):
        self.store = store
        self.keyring = keyring
        self.window = window

    def authenticate(self, env) -> Actor:
        if not isinstance(env, dict) or any(k not in env for k in ENVELOPE_FIELDS + ("sig",)):
            raise AuthError("malformed envelope", "malformed")
        for k in ("event_id", "sender", "type", "nonce", "sig"):
            if not isinstance(env[k], str) or not env[k] or len(env[k]) > 128:
                raise AuthError("malformed envelope", "malformed")
        if isinstance(env["ts"], bool) or not isinstance(env["ts"], (int, float)):
            raise AuthError("malformed envelope", "malformed")
        if not isinstance(env["payload"], dict):
            raise AuthError("malformed envelope", "malformed")
        p = self.store.one("SELECT * FROM principals WHERE id=?", (env["sender"],))
        if p is None or not p["pubkey"]:
            raise AuthError("unknown sender", "unknown_sender")
        if p["status"] != "active":
            raise AuthError("sender not active", "sender_inactive")
        if not verify_envelope(p["pubkey"], env):
            raise AuthError("bad signature", "bad_signature")
        if abs(self.store.now() - float(env["ts"])) > self.window:
            raise AuthError("timestamp outside window", "stale_timestamp")
        return Actor(p["id"], p["kind"], "signed_event")
