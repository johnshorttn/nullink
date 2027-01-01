"""Passkey owner-approval tests: software WebAuthn authenticator against the real gateway Handler.

Covers: non-TTY approve/enroll refused, enrollment (one-time token, console confirm), approval and deny,
replayed and mismatched challenges, expiry, wrong origin, missing user verification, unknown credential,
append-only audit, origin enforcement and rate limits/lockout.
"""
import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import oauth_passkey
import oauth_store
from oauth_gateway import Handler, configure
import tests.oauth_guard as oauth_guard


def setUpModule():
    oauth_guard.install()


def tearDownModule():
    try:
        oauth_guard.assert_clean()
    finally:
        oauth_guard.remove()
from oauth_store import Store, OAuthError, SCOPE, challenge as pkce
from oauth_passkey import Passkeys, PasskeyError, b64u

WEBAUTHN = oauth_passkey.load_webauthn()
ROOT = Path(__file__).resolve().parent.parent
ISSUER_ORIGIN = 'https://nullink.example'


class SoftAuthenticator:
    """Minimal platform authenticator: ES256, attestation 'none', UP+UV flags."""
    def __init__(self, rp_id, origin):
        from cryptography.hazmat.primitives.asymmetric import ec
        self.ec = ec
        self.rp_id, self.origin = rp_id, origin
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(32)
        self.count = 0

    def _client(self, kind, challenge, origin=None):
        return json.dumps({'type': kind, 'challenge': challenge, 'origin': origin or self.origin,
                           'crossOrigin': False}).encode()

    def create(self, options, origin=None, uv=True):
        import cbor2
        nums = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, 'big'), -3: nums.y.to_bytes(32, 'big')})
        flags = 0x41 | (0x04 if uv else 0)
        auth = (hashlib.sha256(options['rp']['id'].encode()).digest() + bytes([flags]) + (0).to_bytes(4, 'big')
                + bytes(16) + len(self.cred_id).to_bytes(2, 'big') + self.cred_id + cose)
        att = cbor2.dumps({'fmt': 'none', 'attStmt': {}, 'authData': auth})
        return {'id': b64u(self.cred_id), 'rawId': b64u(self.cred_id), 'type': 'public-key',
                'response': {'clientDataJSON': b64u(self._client('webauthn.create', options['challenge'], origin)),
                             'attestationObject': b64u(att), 'transports': ['internal']},
                'clientExtensionResults': {}}

    def get(self, options, origin=None, uv=True, rp_id=None):
        from cryptography.hazmat.primitives import hashes
        self.count += 1
        flags = 0x01 | (0x04 if uv else 0)
        auth = hashlib.sha256((rp_id or options['rpId']).encode()).digest() + bytes([flags]) + self.count.to_bytes(4, 'big')
        client = self._client('webauthn.get', options['challenge'], origin)
        sig = self.key.sign(auth + hashlib.sha256(client).digest(), self.ec.ECDSA(hashes.SHA256()))
        return {'id': b64u(self.cred_id), 'rawId': b64u(self.cred_id), 'type': 'public-key',
                'response': {'clientDataJSON': b64u(client), 'authenticatorData': b64u(auth),
                             'signature': b64u(sig), 'userHandle': None},
                'clientExtensionResults': {}}


class FakeTTY(io.StringIO):
    def __init__(self, tty): super().__init__(); self._tty = tty
    def isatty(self): return self._tty


class TerminalTests(unittest.TestCase):
    """Owner-consent commands refuse piped/non-TTY input before anything else (even before the root check)."""
    def run_cli(self, *args, stdin_text='APPROVE\n'):
        return subprocess.run([sys.executable, str(ROOT / 'oauth_store.py'), *args], input=stdin_text,
                              capture_output=True, text=True, timeout=30, cwd=str(ROOT),
                              env={**os.environ, 'MASTER_OAUTH_CONFIG': '/nonexistent/oauth.json'})

    def test_non_tty_approve_refused(self):
        r = self.run_cli('approve', 'a' * 32)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('not a terminal', r.stderr)

    def test_non_tty_enroll_refused(self):
        r = self.run_cli('enroll-passkey', stdin_text='ENROLL\nCONFIRM\n')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('not a terminal', r.stderr)

    def test_non_tty_remove_refused(self):
        r = self.run_cli('remove-passkey', 'ABCDEF', stdin_text='REMOVE\n')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('not a terminal', r.stderr)

    def test_require_terminal_function(self):
        for action in oauth_store.TTY_ACTIONS:
            with self.assertRaises(SystemExit):
                oauth_store.require_terminal(action, FakeTTY(False), FakeTTY(True))
            with self.assertRaises(SystemExit):
                oauth_store.require_terminal(action, FakeTTY(True), FakeTTY(False))
            oauth_store.require_terminal(action, FakeTTY(True), FakeTTY(True))
        oauth_store.require_terminal('pending', FakeTTY(False), FakeTTY(False))  # read-only stays scriptable


class Fixture:
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.config = {'issuer': ISSUER_ORIGIN + '/connect/oauth', 'resource': ISSUER_ORIGIN + '/connect/mcp',
                       'redirect_uris': ['https://chatgpt.com/connector_platform_oauth_redirect',
                                         'https://evil.example/cb'],
                       'database': str(d / 'oauth.sqlite3'), 'passkeys_file': str(d / 'passkeys.json'),
                       'passkey_alert_url': ''}
        self.store = Store(self.config)
        self.keys = Passkeys(self.store, WEBAUTHN)
        self.auth = SoftAuthenticator('nullink.example', ISSUER_ORIGIN)

    def tearDown(self): self.tmp.cleanup()

    def new_request(self, redirect=None):
        redirect = redirect or self.config['redirect_uris'][0]
        client = self.store.register({'redirect_uris': [redirect]})['client_id']
        request, _ = self.store.authorize({'client_id': client, 'redirect_uri': redirect, 'state': 's',
                                           'code_challenge': pkce('a' * 43), 'code_challenge_method': 'S256',
                                           'response_type': 'code', 'resource': self.store.resource, 'scope': SCOPE})
        return request

    def enroll(self, auth=None):
        auth = auth or self.auth
        enrollment, link = self.keys.start_enrollment()
        token = link.split('#', 1)[1]
        options = self.keys.enrollment_options(token)
        result = self.keys.enrollment_verify(token, auth.create(options))
        self.keys.confirm_enrollment(enrollment, 'Test phone')
        return result['code'], token


@unittest.skipIf(WEBAUTHN is None, 'py_webauthn not installed')
class PasskeyStoreTests(Fixture, unittest.TestCase):
    def test_enroll_then_approve(self):
        code, _ = self.enroll()
        self.assertEqual([c['code'] for c in self.keys.credentials()], [code])
        request = self.new_request()
        options = self.keys.approval_options(request, 'approve')
        self.assertEqual(options['userVerification'], 'required')
        self.assertEqual(options['rpId'], 'nullink.example')
        self.keys.approval_verify(request, 'approve', self.auth.get(options))
        self.assertIsNone(self.store.pending_request(request))
        events = [(r['event'], r['method'], r['request']) for r in self.store.audit_log()]
        self.assertIn(('approve', 'passkey', request), events)
        self.assertTrue(self.store.audit_chain_ok())

    def test_deny_with_passkey(self):
        self.enroll()
        request = self.new_request()
        options = self.keys.approval_options(request, 'deny')
        self.keys.approval_verify(request, 'deny', self.auth.get(options))
        self.assertEqual([r['event'] for r in self.store.audit_log()][-1], 'deny')

    def test_replayed_assertion_fails(self):
        self.enroll()
        request = self.new_request()
        assertion = self.auth.get(self.keys.approval_options(request, 'deny'))
        self.keys.approval_verify(request, 'deny', assertion)
        request2 = self.new_request()
        with self.assertRaises(PasskeyError) as e: self.keys.approval_verify(request, 'deny', assertion)
        self.assertEqual(e.exception.code, 'challenge_invalid')
        with self.assertRaises(PasskeyError): self.keys.approval_verify(request2, 'deny', assertion)
        self.assertIsNotNone(self.store.pending_request(request2))

    def test_challenge_single_use_even_after_failure(self):
        self.enroll()
        request = self.new_request()
        options = self.keys.approval_options(request, 'approve')
        with self.assertRaises(PasskeyError):
            self.keys.approval_verify(request, 'approve', self.auth.get(options, origin='https://evil.example'))
        with self.assertRaises(PasskeyError) as e:
            self.keys.approval_verify(request, 'approve', self.auth.get(options))
        self.assertEqual(e.exception.code, 'challenge_invalid')
        self.assertIsNotNone(self.store.pending_request(request))

    def test_challenge_bound_to_request(self):
        self.enroll()
        a, b = self.new_request(), self.new_request()
        options = self.keys.approval_options(a, 'approve')
        with self.assertRaises(PasskeyError) as e:
            self.keys.approval_verify(b, 'approve', self.auth.get(options))
        self.assertEqual(e.exception.code, 'challenge_mismatch')
        self.assertIsNotNone(self.store.pending_request(a))
        self.assertIsNotNone(self.store.pending_request(b))

    def test_challenge_bound_to_decision(self):
        self.enroll()
        request = self.new_request()
        options = self.keys.approval_options(request, 'deny')
        with self.assertRaises(PasskeyError) as e:
            self.keys.approval_verify(request, 'approve', self.auth.get(options))
        self.assertEqual(e.exception.code, 'challenge_mismatch')
        self.assertIsNotNone(self.store.pending_request(request))

    def test_expired_challenge(self):
        self.enroll()
        request = self.new_request()
        options = self.keys.approval_options(request, 'approve')
        later = time.time() + oauth_passkey.CHALLENGE_TTL + 5
        with patch('oauth_passkey.time.time', return_value=later):
            with self.assertRaises(PasskeyError) as e:
                self.keys.approval_verify(request, 'approve', self.auth.get(options))
        self.assertEqual(e.exception.code, 'challenge_invalid')

    def test_forged_challenge_fails(self):
        self.enroll()
        request = self.new_request()
        options = dict(self.keys.approval_options(request, 'approve'))
        options['challenge'] = b64u(os.urandom(16) + oauth_passkey.binding(request, 'approve'))
        with self.assertRaises(PasskeyError) as e:
            self.keys.approval_verify(request, 'approve', self.auth.get(options))
        self.assertEqual(e.exception.code, 'challenge_invalid')

    def test_wrong_origin_and_rp_and_uv(self):
        self.enroll()
        request = self.new_request()
        for kwargs in ({'origin': 'https://nullink.example.evil'}, {'rp_id': 'evil.example'}, {'uv': False}):
            options = self.keys.approval_options(request, 'approve')
            with self.assertRaises(PasskeyError) as e:
                self.keys.approval_verify(request, 'approve', self.auth.get(options, **kwargs))
            self.assertIn(e.exception.code, ('verification_failed', 'user_verification_required'), kwargs)
        self.assertIsNotNone(self.store.pending_request(request))

    def test_unknown_credential(self):
        self.enroll()
        stranger = SoftAuthenticator('nullink.example', ISSUER_ORIGIN)
        request = self.new_request()
        options = self.keys.approval_options(request, 'approve')
        with self.assertRaises(PasskeyError) as e:
            self.keys.approval_verify(request, 'approve', stranger.get(options))
        self.assertEqual(e.exception.code, 'unknown_credential')

    def test_no_passkey_means_no_web_approval(self):
        request = self.new_request()
        with self.assertRaises(PasskeyError) as e: self.keys.approval_options(request, 'approve')
        self.assertEqual(e.exception.code, 'no_passkey')

    def test_registered_but_unconfirmed_is_not_trusted(self):
        enrollment, link = self.keys.start_enrollment()
        token = link.split('#', 1)[1]
        self.keys.enrollment_verify(token, self.auth.create(self.keys.enrollment_options(token)))
        self.assertEqual(self.keys.credentials(), [])
        self.keys.cancel_enrollment(enrollment)
        with self.assertRaises(PasskeyError): self.keys.confirm_enrollment(enrollment, 'x')
        self.assertEqual(self.keys.credentials(), [])

    def test_enrollment_token_single_use_and_expiry(self):
        _, token = self.enroll()
        with self.assertRaises(PasskeyError) as e: self.keys.enrollment_options(token)
        self.assertEqual(e.exception.code, 'enrollment_invalid')
        _, link = self.keys.start_enrollment()
        token = link.split('#', 1)[1]
        with patch('oauth_passkey.time.time', return_value=time.time() + oauth_passkey.ENROLL_TTL + 1):
            with self.assertRaises(PasskeyError): self.keys.enrollment_options(token)
        with self.assertRaises(PasskeyError): self.keys.enrollment_options('x' * 43)

    def test_enrollment_requires_uv_and_origin(self):
        _, link = self.keys.start_enrollment()
        token = link.split('#', 1)[1]
        with self.assertRaises(PasskeyError):
            self.keys.enrollment_verify(token, self.auth.create(self.keys.enrollment_options(token), uv=False))
        with self.assertRaises(PasskeyError):
            self.keys.enrollment_verify(token, self.auth.create(self.keys.enrollment_options(token), origin='https://evil.example'))
        self.assertEqual(self.keys.credentials(), [])

    def test_new_enrollment_cancels_previous_link(self):
        _, first = self.keys.start_enrollment()
        self.keys.start_enrollment()
        with self.assertRaises(PasskeyError): self.keys.enrollment_options(first.split('#', 1)[1])

    def test_remove_passkey(self):
        code, _ = self.enroll()
        self.keys.remove(code)
        self.assertEqual(self.keys.credentials(), [])
        self.assertEqual(self.store.audit_log()[-1]['event'], 'passkey_removed')

    def test_audit_append_only(self):
        self.store.decide(self.new_request(), False, method='cli')
        import sqlite3
        with self.store.db() as db:
            with self.assertRaises(sqlite3.DatabaseError): db.execute("UPDATE audit SET event='approve'")
        with self.store.db() as db:
            with self.assertRaises(sqlite3.DatabaseError): db.execute('DELETE FROM audit')
        row = self.store.audit_log()[-1]
        self.assertEqual((row['event'], row['method']), ('deny', 'cli'))
        self.assertTrue(self.store.audit_chain_ok())

    def test_enrollment_alert_sent(self):
        sent = []
        with patch.object(Passkeys, 'notify', lambda self, kind, **f: sent.append((kind, f))):
            code, _ = self.enroll()
        self.assertEqual(sent, [('passkey_enrolled', {'code': code})])

    def test_credentials_file_has_no_private_material(self):
        self.enroll()
        data = json.loads(Path(self.config['passkeys_file']).read_text())
        self.assertEqual(set(data['credentials'][0]) - {'id', 'public_key', 'sign_count', 'aaguid', 'backed_up',
                                                        'device_type', 'rp_id', 'name', 'created'}, set())
        self.assertEqual(oct(Path(self.config['passkeys_file']).stat().st_mode & 0o777), '0o640')


class CLITests(Fixture, unittest.TestCase):
    def test_cli_approve_still_works_and_is_audited(self):
        request = self.new_request()
        argv = ['oauth_store.py', 'approve', request]
        with patch.object(sys, 'argv', argv), patch('oauth_store.load_config', return_value=self.config), \
                patch('os.geteuid', return_value=0), patch('oauth_store.require_terminal'), \
                patch('builtins.input', return_value='APPROVE'), patch('sys.stdout', new_callable=io.StringIO):
            oauth_store.main()
        self.assertIsNone(self.store.pending_request(request))
        self.assertEqual([(r['event'], r['method']) for r in self.store.audit_log()][-1], ('approve', 'cli'))

    def test_cli_approve_wrong_word_cancels(self):
        request = self.new_request()
        with patch.object(sys, 'argv', ['oauth_store.py', 'approve', request]), \
                patch('oauth_store.load_config', return_value=self.config), patch('os.geteuid', return_value=0), \
                patch('oauth_store.require_terminal'), patch('builtins.input', return_value='yes'), \
                patch('sys.stdout', new_callable=io.StringIO), patch('sys.stderr', new_callable=io.StringIO):
            with self.assertRaises(SystemExit): oauth_store.main()
        self.assertIsNotNone(self.store.pending_request(request))


@unittest.skipIf(WEBAUTHN is None, 'py_webauthn not installed')
class PasskeyHTTPTests(Fixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        configure(self.server, self.store, self.keys)
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.base = 'http://127.0.0.1:' + str(self.server.server_port) + '/connect/oauth/passkey/'

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join()
        super().tearDown()

    def post(self, name, data, origin=ISSUER_ORIGIN):
        headers = {'Content-Type': 'application/json'}
        if origin: headers['Origin'] = origin
        try:
            with urlopen(Request(self.base + name, data=json.dumps(data).encode(), headers=headers)) as r:
                return r.status, json.load(r)
        except HTTPError as e:
            return e.code, json.loads(e.read() or b'{}')

    def get(self, path):
        try:
            with urlopen(self.base + path) as r:
                return r.status, r.read().decode(), r.headers
        except HTTPError as e:
            return e.code, e.read().decode(), e.headers

    def test_http_enroll_and_approve(self):
        _, link = self.keys.start_enrollment()
        token = link.split('#', 1)[1]
        st, options = self.post('enroll/options', {'token': token})
        self.assertEqual(st, 200)
        st, result = self.post('enroll/verify', {'token': token, 'credential': self.auth.create(options)})
        self.assertEqual(st, 200)
        self.assertEqual(result['code'], oauth_passkey.credential_code(self.auth.cred_id))
        self.keys.confirm_enrollment(self.store.audit_log()[-1]['detail'], 'phone')
        request = self.new_request()
        st, page, headers = self.get('approve?' + urlencode({'request': request}))
        self.assertEqual(st, 200)
        self.assertIn('full admin', page)
        self.assertIn('chatgpt.com', page)
        self.assertIn('Approve with fingerprint', page)
        self.assertIn("script-src 'self'", headers['Content-Security-Policy'])
        st, options = self.post('approve/options', {'request': request, 'decision': 'approve'})
        self.assertEqual(st, 200)
        assertion = self.auth.get(options)
        st, out = self.post('approve/verify', {'request': request, 'decision': 'approve', 'credential': assertion})
        self.assertEqual((st, out), (200, {'ok': True, 'decision': 'approve'}))
        st, out = self.post('approve/verify', {'request': request, 'decision': 'approve', 'credential': assertion})
        self.assertEqual(st, 400)
        self.assertEqual(out['error'], 'challenge_invalid')

    def test_page_highlights_non_chatgpt_redirect(self):
        self.enroll()
        request = self.new_request('https://evil.example/cb')
        st, page, _ = self.get('approve?' + urlencode({'request': request}))
        self.assertIn('class="warn"', page)
        self.assertIn('NOT chatgpt.com', page)

    def test_page_for_unknown_request(self):
        st, page, _ = self.get('approve?request=' + 'f' * 32)
        self.assertEqual(st, 200)
        self.assertIn('no longer pending', page)
        self.assertNotIn('Approve with fingerprint', page)

    def test_origin_required(self):
        self.enroll()
        request = self.new_request()
        for origin in (None, 'https://evil.example', 'null'):
            st, out = self.post('approve/options', {'request': request, 'decision': 'approve'}, origin=origin)
            self.assertEqual(st, 403, origin)

    def test_rate_limit_and_failure_lockout(self):
        self.enroll()
        request = self.new_request()
        for _ in range(5):
            st, _ = self.post('approve/verify', {'request': request, 'decision': 'approve',
                                                 'credential': {'response': {'clientDataJSON': b64u(b'{}')}}})
            self.assertEqual(st, 400)
        st, out = self.post('approve/verify', {'request': request, 'decision': 'approve', 'credential': {}})
        self.assertEqual((st, out['error']), (429, 'too_many_failures'))
        for _ in range(20):
            self.server.rates.setdefault(('passkey/approve/options', '127.0.0.1'), __import__('collections').deque()).append(time.monotonic())
        st, _ = self.post('approve/options', {'request': request, 'decision': 'approve'})
        self.assertEqual(st, 429)

    def test_static_assets(self):
        st, js, headers = self.get('app.js')
        self.assertEqual(st, 200)
        self.assertIn('navigator.credentials.get', js)
        self.assertTrue(headers['Content-Type'].startswith('text/javascript'))

    def test_authorize_alerts_only_when_enrolled(self):
        sent = []
        with patch.object(Passkeys, 'notify', lambda self, kind, **f: sent.append((kind, f))):
            redirect = self.config['redirect_uris'][0]
            client = self.store.register({'redirect_uris': [redirect]})['client_id']
            args = {'client_id': client, 'redirect_uri': redirect, 'state': 's', 'code_challenge': pkce('a' * 43),
                    'code_challenge_method': 'S256', 'response_type': 'code', 'resource': self.store.resource, 'scope': SCOPE}
            root = 'http://127.0.0.1:' + str(self.server.server_port) + '/connect/oauth/authorize?' + urlencode(args)
            for expect in (0, 1):
                if expect: self.enroll()
                try: urlopen(root)
                except HTTPError: pass
                deadline = time.time() + 2
                while len(sent) < expect and time.time() < deadline: time.sleep(0.02)
                self.assertEqual(len([k for k, _ in sent if k == 'approval']), expect)
        self.assertEqual(sent[-1][1]['redirect_host'], 'chatgpt.com')


if __name__ == '__main__':
    unittest.main()
