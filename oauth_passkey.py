"""Passkey (WebAuthn) owner approval for Nullink OAuth connection requests.

The owner approves or denies a pending OAuth request on his phone with an enrolled passkey (user
verification required: fingerprint, face or device PIN). Nothing else approves through the web:
no bearer tokens, static links or replayable values. The WebAuthn challenge embeds a binding to the
request id and decision, is stored server-side, is single-use and expires in two minutes.

Passkeys are enrolled only from the root console (oauth_store.py enroll-passkey, typed ENROLL then
CONFIRM, TTY required). Trusted public keys live in a root-owned file the gateway can read but not
write (passkeys_file, default /etc/nullink-master/passkeys.json, root:nullink-master 0640).

Uses py_webauthn (duo-labs). If it is not importable from system packages, a root-owned vendor
directory (NULLINK_PASSKEY_VENDOR, default /opt/nullink-master/vendor) is tried; without it the
passkey endpoints answer 503 and the console approve path keeps working.
"""
import base64
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

# The on-disk production config, not MASTER_OAUTH_CONFIG. Tests point that variable
# at a temp file; approval alerts must still refuse the live owner URL from there.
PRODUCTION_OAUTH_CONFIG = '/etc/nullink-master/oauth.json'
LIVE_ALERT_PORTS = (8766, 8775)

CHALLENGE_TTL = 120
ENROLL_TTL = 600
DECISIONS = ('approve', 'deny')
BIND_PREFIX = b'nullink-oauth-passkey-v1|'


class PasskeyError(ValueError):
    def __init__(self, code, status=400):
        super().__init__(code)
        self.code = code
        self.status = status


def _vendor_ok(path):
    """Only use a vendor dir that root owns and nobody else can write (it is imported into a root CLI)."""
    try:
        for p in [path] + [os.path.join(dp, d) for dp, ds, _ in os.walk(path) for d in ds]:
            st = os.stat(p)
            if st.st_uid != 0 or st.st_mode & 0o022: return False
        return True
    except OSError:
        return False


def load_webauthn():
    try:
        import webauthn  # noqa: F401
        return webauthn
    except ImportError:
        pass
    vendor = os.environ.get('NULLINK_PASSKEY_VENDOR', '/opt/nullink-master/vendor')
    if vendor and os.path.isdir(vendor) and _vendor_ok(vendor):
        if vendor not in sys.path: sys.path.append(vendor)  # appended: system cryptography/pyOpenSSL win
        try:
            import webauthn  # noqa: F401
            return webauthn
        except ImportError:
            return None
    return None


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def unb64u(text):
    if not isinstance(text, str) or len(text) > 4096: raise PasskeyError('invalid_request')
    try:
        return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    except (ValueError, TypeError):
        raise PasskeyError('invalid_request')


def binding(subject, decision):
    return hashlib.sha256(BIND_PREFIX + subject.encode('ascii') + b'|' + decision.encode('ascii')).digest()[:16]


def credential_code(credential_id):
    """Short human-checkable code for a credential (shown on phone and console)."""
    return hashlib.sha256(credential_id).hexdigest()[:6].upper()


def digest(value):
    return hashlib.sha256(value.encode('ascii')).hexdigest()


def live_owner_alert(url):
    """True for the production Nullink owner-alert endpoint on the local admin ports."""
    if not isinstance(url, str) or not url:
        return False
    parts = urlsplit(url)
    host = (parts.hostname or '').lower()
    if host not in ('127.0.0.1', 'localhost', '::1'):
        return False
    if parts.port not in LIVE_ALERT_PORTS:
        return False
    return parts.path.rstrip('/') == '/api/admin/oauth-alert'


def production_db_path():
    """Database path named by the production OAuth config, or None if it cannot be read."""
    try:
        with open(PRODUCTION_OAUTH_CONFIG, encoding='utf-8') as fh:
            cfg = json.load(fh)
        path = cfg.get('database') if isinstance(cfg, dict) else None
        if not isinstance(path, str) or not path or '\x00' in path:
            return None
        return os.path.realpath(path)
    except (OSError, ValueError):
        return None


def is_production_store(store):
    """True only when this store is the database configured for production OAuth."""
    prod = production_db_path()
    if not prod:
        return False
    try:
        return os.path.realpath(store.path) == prod
    except (OSError, ValueError, AttributeError):
        return False


def log_alert_skip(reason):
    """Log a refused owner alert without the request id, URL, or credential."""
    try:
        print('nullink-oauth-alert skipped: ' + reason, file=sys.stderr, flush=True)
    except Exception:  # noqa: BLE001
        pass


class Passkeys:
    def __init__(self, store, webauthn_module=None):
        self.store = store
        cfg = store.config
        issuer = urlsplit(store.issuer)
        self.origin = issuer.scheme + '://' + issuer.netloc
        self.host = issuer.hostname
        self.rp_id = cfg.get('passkey_rp_id') or self.host
        if not (self.host == self.rp_id or self.host.endswith('.' + self.rp_id)):
            raise ValueError('passkey_rp_id must be the issuer host or a parent domain of it')
        self.rp_name = cfg.get('passkey_rp_name', 'Nullink')
        self.file = Path(cfg.get('passkeys_file', '/etc/nullink-master/passkeys.json'))
        self.base = store.issuer + '/passkey'
        self.alert_url = cfg.get('passkey_alert_url',
                                 os.environ.get('NULLINK_URL', 'http://127.0.0.1:8766').rstrip('/') + '/api/admin/oauth-alert')
        self.wa = webauthn_module

    # ------------------------------------------------------------------ library
    def lib(self):
        if self.wa is None: self.wa = load_webauthn()
        if self.wa is None: raise PasskeyError('passkeys_unavailable', 503)
        return self.wa

    @property
    def available(self):
        try:
            self.lib()
            return True
        except PasskeyError:
            return False

    # ------------------------------------------------------------------ trusted credentials (root-owned file)
    def credentials(self):
        try:
            data = json.loads(self.file.read_text(encoding='utf-8'))
        except FileNotFoundError:
            return []
        except (OSError, ValueError):
            return []
        creds = data.get('credentials') if isinstance(data, dict) else None
        out = []
        for c in creds or []:
            if isinstance(c, dict) and isinstance(c.get('id'), str) and isinstance(c.get('public_key'), str):
                c = dict(c)
                c['code'] = credential_code(unb64u(c['id']))
                out.append(c)
        return out

    def _write(self, creds):
        """Console (root) only. Atomic replace; root:nullink-master 0640 when run as root."""
        clean = [{k: v for k, v in c.items() if k != 'code'} for c in creds]
        tmp = self.file.with_name('.' + self.file.name + '.tmp')
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            json.dump({'version': 1, 'rp_id': self.rp_id, 'credentials': clean}, fh, indent=2)
        os.chmod(tmp, 0o640)
        if os.geteuid() == 0:
            try:
                import grp
                os.chown(tmp, 0, grp.getgrnam(self.store.config.get('passkeys_group', 'nullink-master')).gr_gid)
            except KeyError:
                os.chown(tmp, 0, 0)
        os.replace(tmp, self.file)

    def remove(self, code):
        creds = self.credentials()
        keep = [c for c in creds if c['code'] != code]
        if len(keep) == len(creds): raise PasskeyError('unknown_credential')
        gone = [c for c in creds if c['code'] == code][0]
        self._write(keep)
        with self.store.db() as db:
            self.store.audit(db, 'passkey_removed', 'cli', credential=gone['id'], detail=gone.get('name'))
        self.notify('passkey_removed', code=code)

    # ------------------------------------------------------------------ challenges
    def _new_challenge(self, db, purpose, subject, decision, expires=None):
        now = time.time()
        db.execute('DELETE FROM passkey_challenges WHERE expires<?', (now - 3600,))
        live = db.execute('SELECT count(*) FROM passkey_challenges WHERE subject=? AND used=0 AND expires>?',
                          (subject, now)).fetchone()[0]
        if live >= 10: raise PasskeyError('too_many_challenges', 429)
        challenge = secrets.token_bytes(16) + binding(subject, decision)
        db.execute('INSERT INTO passkey_challenges VALUES(?,?,?,?,?,0,?)',
                   (b64u(challenge), purpose, subject, decision, min(now + CHALLENGE_TTL, expires or now + CHALLENGE_TTL), now))
        return challenge

    @staticmethod
    def _client_challenge(credential):
        try:
            client = json.loads(unb64u(credential['response']['clientDataJSON']))
            value = client['challenge']
        except (KeyError, TypeError, ValueError):
            raise PasskeyError('invalid_request')
        if not isinstance(value, str): raise PasskeyError('invalid_request')
        return value

    def _burn(self, purpose, credential):
        """Consume the challenge named in clientDataJSON exactly once (even if verification then fails)."""
        value = self._client_challenge(credential)
        with self.store.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM passkey_challenges WHERE challenge=? AND purpose=?', (value, purpose)).fetchone()
            used = db.execute('UPDATE passkey_challenges SET used=1 WHERE challenge=? AND purpose=? AND used=0 AND expires>?',
                              (value, purpose, time.time()))
            if not row or used.rowcount != 1: raise PasskeyError('challenge_invalid')
            return dict(row), unb64u(value)

    def _fail(self, code, request=None, credential=None, status=400):
        try:
            with self.store.db() as db:
                self.store.audit(db, 'passkey_failed', 'passkey', request=request, credential=credential, detail=code)
        except Exception:  # noqa: BLE001
            pass
        return PasskeyError(code, status)

    # ------------------------------------------------------------------ approval
    def approval_options(self, request, decision):
        wa = self.lib()
        if decision not in DECISIONS: raise PasskeyError('invalid_request')
        creds = self.credentials()
        if not creds: raise PasskeyError('no_passkey', 409)
        row = self.store.pending_request(request)
        if not row: raise PasskeyError('request_not_pending', 410)
        from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement
        with self.store.db() as db:
            db.execute('BEGIN IMMEDIATE')
            challenge = self._new_challenge(db, 'approve', request, decision, row['expires'])
        options = wa.generate_authentication_options(
            rp_id=self.rp_id, challenge=challenge, timeout=CHALLENGE_TTL * 1000,
            allow_credentials=[PublicKeyCredentialDescriptor(id=unb64u(c['id'])) for c in creds],
            user_verification=UserVerificationRequirement.REQUIRED)
        return json.loads(wa.options_to_json(options))

    def approval_verify(self, request, decision, credential):
        wa = self.lib()
        if decision not in DECISIONS or not isinstance(credential, dict): raise PasskeyError('invalid_request')
        try:
            row, challenge = self._burn('approve', credential)
        except PasskeyError as exc:
            raise self._fail(exc.code, request if isinstance(request, str) else None)
        if row['subject'] != request or row['decision'] != decision or challenge[16:] != binding(request, decision):
            raise self._fail('challenge_mismatch', row['subject'])
        raw = credential.get('rawId')
        match = [c for c in self.credentials() if c['id'] == raw]
        if not match: raise self._fail('unknown_credential', request)
        cred = match[0]
        with self.store.db() as db:
            counter = db.execute('SELECT count FROM passkey_counters WHERE credential=?', (cred['id'],)).fetchone()
        try:
            verified = wa.verify_authentication_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=self.rp_id,
                expected_origin=self.origin, credential_public_key=unb64u(cred['public_key']),
                credential_current_sign_count=counter['count'] if counter else 0, require_user_verification=True)
        except Exception:  # noqa: BLE001 - any library rejection is a failed approval
            raise self._fail('verification_failed', request, cred['id'])
        if not getattr(verified, 'user_verified', False): raise self._fail('user_verification_required', request, cred['id'])
        with self.store.db() as db:
            db.execute('INSERT OR REPLACE INTO passkey_counters VALUES(?,?)', (cred['id'], int(verified.new_sign_count)))
        try:
            self.store.decide(request, decision == 'approve', method='passkey', credential=cred['id'])
        except Exception:  # noqa: BLE001
            raise self._fail('request_not_pending', request, cred['id'], 410)
        return {'ok': True, 'decision': decision}

    # ------------------------------------------------------------------ enrollment
    def start_enrollment(self):
        token = secrets.token_urlsafe(32)
        enrollment = secrets.token_hex(8)
        now = time.time()
        with self.store.db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute("UPDATE passkey_enrollments SET state='cancelled' WHERE state IN ('open','registered')")
            db.execute('INSERT INTO passkey_enrollments VALUES(?,?,?,?,NULL,?)', (enrollment, digest(token), now + ENROLL_TTL, 'open', now))
            self.store.audit(db, 'passkey_enroll_started', 'cli', detail=enrollment)
        return enrollment, self.base + '/enroll#' + token

    def _open_enrollment(self, token):
        if not isinstance(token, str) or not 20 <= len(token) <= 100: raise PasskeyError('enrollment_invalid', 403)
        with self.store.db() as db:
            row = db.execute("SELECT * FROM passkey_enrollments WHERE token=? AND state='open' AND expires>?",
                             (digest(token), time.time())).fetchone()
        if not row: raise PasskeyError('enrollment_invalid', 403)
        return dict(row)

    def enrollment_options(self, token):
        wa = self.lib()
        row = self._open_enrollment(token)
        from webauthn.helpers.structs import (AttestationConveyancePreference, AuthenticatorSelectionCriteria,
                                              PublicKeyCredentialDescriptor, ResidentKeyRequirement,
                                              UserVerificationRequirement)
        from webauthn.helpers.cose import COSEAlgorithmIdentifier
        with self.store.db() as db:
            db.execute('BEGIN IMMEDIATE')
            challenge = self._new_challenge(db, 'enroll', row['id'], 'enroll', row['expires'])
        options = wa.generate_registration_options(
            rp_id=self.rp_id, rp_name=self.rp_name, user_id=secrets.token_bytes(16), user_name='owner@nullink',
            user_display_name='Nullink owner approvals', challenge=challenge, timeout=CHALLENGE_TTL * 1000,
            attestation=AttestationConveyancePreference.NONE,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED, user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=unb64u(c['id'])) for c in self.credentials()],
            supported_pub_key_algs=[COSEAlgorithmIdentifier.ECDSA_SHA_256, COSEAlgorithmIdentifier.EDDSA,
                                    COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256])
        return json.loads(wa.options_to_json(options))

    def enrollment_verify(self, token, credential):
        wa = self.lib()
        if not isinstance(credential, dict): raise PasskeyError('invalid_request')
        row = self._open_enrollment(token)
        try:
            challenge_row, challenge = self._burn('enroll', credential)
        except PasskeyError as exc:
            raise self._fail(exc.code)
        if challenge_row['subject'] != row['id'] or challenge[16:] != binding(row['id'], 'enroll'):
            raise self._fail('challenge_mismatch')
        try:
            verified = wa.verify_registration_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=self.rp_id,
                expected_origin=self.origin, require_user_verification=True)
        except Exception:  # noqa: BLE001
            raise self._fail('verification_failed')
        cred_id = verified.credential_id
        record = {'id': b64u(cred_id), 'public_key': b64u(verified.credential_public_key),
                  'sign_count': int(verified.sign_count), 'aaguid': str(verified.aaguid),
                  'backed_up': bool(getattr(verified, 'credential_backed_up', False)),
                  'device_type': str(getattr(getattr(verified, 'credential_device_type', None), 'value', '')),
                  'rp_id': self.rp_id}
        with self.store.db() as db:
            db.execute('BEGIN IMMEDIATE')
            done = db.execute("UPDATE passkey_enrollments SET state='registered', credential=? WHERE id=? AND state='open' AND expires>?",
                              (json.dumps(record), row['id'], time.time()))
            if done.rowcount != 1: raise PasskeyError('enrollment_invalid', 403)
            self.store.audit(db, 'passkey_registered', 'webauthn', credential=record['id'], detail=row['id'])
        return {'ok': True, 'code': credential_code(cred_id)}

    def enrollment(self, enrollment):
        with self.store.db() as db:
            row = db.execute('SELECT * FROM passkey_enrollments WHERE id=?', (enrollment,)).fetchone()
        return dict(row) if row else None

    def wait_registered(self, enrollment, poll=1.0):
        while True:
            row = self.enrollment(enrollment)
            if not row or row['state'] not in ('open', 'registered') or row['expires'] <= time.time(): return None
            if row['state'] == 'registered':
                row['code'] = credential_code(unb64u(json.loads(row['credential'])['id']))
                return row
            time.sleep(poll)

    def cancel_enrollment(self, enrollment):
        with self.store.db() as db:
            db.execute("UPDATE passkey_enrollments SET state='cancelled' WHERE id=? AND state IN ('open','registered')", (enrollment,))
            self.store.audit(db, 'passkey_enroll_cancelled', 'cli', detail=enrollment)

    def confirm_enrollment(self, enrollment, name):
        """Console (root) only: trust the registered credential after the owner typed CONFIRM."""
        with self.store.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute("SELECT * FROM passkey_enrollments WHERE id=? AND state='registered'", (enrollment,)).fetchone()
            if not row: raise PasskeyError('enrollment_invalid')
            record = json.loads(row['credential'])
            record.update({'name': str(name)[:40], 'created': time.time()})
            creds = [c for c in self.credentials() if c['id'] != record['id']] + [record]
            self._write(creds)
            db.execute("UPDATE passkey_enrollments SET state='confirmed' WHERE id=?", (enrollment,))
            db.execute('INSERT OR REPLACE INTO passkey_counters VALUES(?,?)', (record['id'], record.get('sign_count', 0)))
            self.store.audit(db, 'passkey_enrolled', 'cli', credential=record['id'], detail=record['name'])
        self.notify('passkey_enrolled', code=credential_code(unb64u(record['id'])))
        return record

    # ------------------------------------------------------------------ owner alert (Slack DM through Nullink)
    def notify(self, kind, **fields):
        """Best-effort, content-light alert via the Nullink localhost owner-DM endpoint. Never raises.

        A non-production store (unit tests, a temp DB) must not POST to the live owner URL.
        Fail closed: if the production database cannot be confirmed, skip the live URL.
        """
        if not self.alert_url: return False
        try:
            if live_owner_alert(self.alert_url) and not is_production_store(self.store):
                log_alert_skip('store is not the production oauth database')
                return False
            req = urllib.request.Request(self.alert_url, data=json.dumps({'kind': kind, **fields}).encode(),
                                         headers={'Content-Type': 'application/json'}, method='POST')
            with urllib.request.urlopen(req, timeout=5) as r:
                return 200 <= r.status < 300
        except Exception:  # noqa: BLE001
            return False
