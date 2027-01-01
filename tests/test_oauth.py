import base64
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlencode, parse_qs, urlsplit
from urllib.request import Request, urlopen, build_opener, HTTPRedirectHandler
import urllib.request
from urllib.error import HTTPError

import oauth_store
from oauth_store import Store, OAuthError, challenge, SCOPE
from oauth_gateway import Handler, configure
from oauth_passkey import Passkeys, PasskeyError, live_owner_alert, is_production_store, production_db_path, PRODUCTION_OAUTH_CONFIG
from http.server import ThreadingHTTPServer
import tests.oauth_guard as oauth_guard


def setUpModule():
    oauth_guard.install()


def tearDownModule():
    try:
        oauth_guard.assert_clean()
    finally:
        oauth_guard.remove()


class OAuthFixture:
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config = {'issuer':'https://nullink.example/connect/oauth',
                       'resource':'https://nullink.example/connect/mcp',
                       'redirect_uris':['https://chatgpt.com/connector_platform_oauth_redirect'],
                       'database':str(Path(self.tmp.name)/'oauth.sqlite3'),
                       'passkeys_file':str(Path(self.tmp.name)/'passkeys.json'),
                       'passkey_alert_url':''}
        self.store = Store(self.config)
        self.redirect = self.config['redirect_uris'][0]
        self.client = self.store.register({'redirect_uris':[self.redirect]})['client_id']
        self.verifier = 'a'*43
    def tearDown(self): self.tmp.cleanup()
    def args(self):
        return {'client_id':self.client, 'redirect_uri':self.redirect, 'state':'opaque-state',
                'code_challenge':challenge(self.verifier), 'code_challenge_method':'S256',
                'response_type':'code', 'resource':self.store.resource, 'scope':SCOPE}
    def code(self):
        request, browser = self.store.authorize(self.args())
        self.assertIsNone(self.store.poll(request, browser))
        self.store.decide(request, True)
        target = self.store.poll(request, browser)
        params = parse_qs(urlsplit(target).query)
        self.assertEqual(params['iss'], [self.store.issuer])
        self.assertEqual(params['state'], ['opaque-state'])
        return params['code'][0]
    def token_args(self, code=None):
        return {'grant_type':'authorization_code', 'code':code or self.code(),
                'client_id':self.client, 'redirect_uri':self.redirect,
                'code_verifier':self.verifier, 'resource':self.store.resource}

class OAuthTests(OAuthFixture, unittest.TestCase):
    def test_full_flow(self):
        tokens = self.store.token(self.token_args())
        self.assertTrue(self.store.valid(tokens['access_token']))
        self.assertFalse(self.store.valid(tokens['refresh_token']))
        self.assertFalse(self.store.valid('legacy-token'))
    def test_unapproved_cannot_get_code(self):
        request, browser = self.store.authorize(self.args())
        self.assertIsNone(self.store.poll(request, browser))
        with self.assertRaises(OAuthError): self.store.poll(request, 'wrong-browser')
    def test_deny_returns_issuer(self):
        request, browser = self.store.authorize(self.args())
        self.store.decide(request, False)
        params = parse_qs(urlsplit(self.store.poll(request, browser)).query)
        self.assertEqual(params['error'], ['access_denied'])
        self.assertEqual(params['iss'], [self.store.issuer])
    def test_pkce_wrong_verifier(self):
        args = self.token_args()
        args['code_verifier'] = 'b'*43
        with self.assertRaises(OAuthError): self.store.token(args)
    def test_code_replay_revokes_grant(self):
        args = self.token_args()
        token = self.store.token(args)['access_token']
        with self.assertRaises(OAuthError): self.store.token(args)
        self.assertFalse(self.store.valid(token))
    def test_refresh_rotation_and_replay(self):
        token = self.store.token(self.token_args())
        args = {'grant_type':'refresh_token', 'refresh_token':token['refresh_token'],
                'client_id':self.client, 'resource':self.store.resource}
        newer = self.store.token(args)
        self.assertTrue(self.store.valid(newer['access_token']))
        with self.assertRaises(OAuthError): self.store.token(args)
        self.assertFalse(self.store.valid(newer['access_token']))
        self.assertFalse(self.store.valid(token['access_token']))
    def test_expired_access(self):
        token = self.store.token(self.token_args())['access_token']
        with patch('oauth_store.time.time', return_value=time.time()+700):
            self.assertFalse(self.store.valid(token))
    def test_expired_code(self):
        args = self.token_args()
        with patch('oauth_store.time.time', return_value=time.time()+100):
            with self.assertRaises(OAuthError): self.store.token(args)
    def test_expired_request(self):
        request, browser = self.store.authorize(self.args())
        with patch('oauth_store.time.time', return_value=time.time()+700):
            with self.assertRaises(OAuthError): self.store.decide(request, True)
            with self.assertRaises(OAuthError): self.store.poll(request, browser)
    def test_wrong_resource_or_scope(self):
        for key, value in [('resource','https://other.example'), ('scope','other'), ('code_challenge_method','plain')]:
            args=self.args(); args[key]=value
            with self.assertRaises(OAuthError): self.store.authorize(args)
        args=self.token_args(); args['resource']='https://other.example'
        with self.assertRaises(OAuthError): self.store.token(args)
    def test_wrong_client_or_redirect(self):
        for key in ['client_id','redirect_uri']:
            args=self.token_args(); args[key]='wrong'
            with self.assertRaises(OAuthError): self.store.token(args)
    def test_redirect_registration(self):
        with self.assertRaises(OAuthError): self.store.register({'redirect_uris':['https://evil.example']})
        # Registrations for the same fixed public callback are idempotent.
        self.assertEqual(self.store.register({'redirect_uris':[self.redirect]})['client_id'],self.client)
    def test_tokens_hashed_at_rest(self):
        token=self.store.token(self.token_args())
        data=Path(self.config['database']).read_bytes()
        self.assertNotIn(token['access_token'].encode(),data)
        self.assertNotIn(token['refresh_token'].encode(),data)
    def test_revoke(self):
        token=self.store.token(self.token_args())
        self.store.revoke(token['refresh_token'],self.client)
        self.assertFalse(self.store.valid(token['access_token']))
    def test_revoke_all(self):
        token=self.store.token(self.token_args())
        self.store.revoke_all()
        self.assertFalse(self.store.valid(token['access_token']))
    def test_database_resource_binding(self):
        with self.assertRaises(ValueError): Store({**self.config,'resource':'https://nullink.example/other'})
    def test_concurrent_code_redemption(self):
        args=self.token_args()
        outcomes=[]
        def exchange():
            try: outcomes.append(self.store.token(args))
            except OAuthError: outcomes.append(None)
        threads=[threading.Thread(target=exchange) for _ in range(2)]
        for t in threads:t.start()
        for t in threads:t.join()
        self.assertEqual(sum(r is not None for r in outcomes),1)
    def test_browser_poll_one_time(self):
        request,browser=self.store.authorize(self.args())
        self.store.decide(request,True)
        self.store.poll(request,browser)
        with self.assertRaises(OAuthError): self.store.poll(request,browser)


class HTTPFixture(OAuthFixture):
    def setUp(self):
        super().setUp()
        self.keys=Passkeys(self.store)
        self.assertEqual(self.keys.alert_url, '')
        self.assertEqual(os.path.normpath(str(self.keys.file)), os.path.normpath(self.config['passkeys_file']))
        self.assertFalse(str(self.keys.file).startswith('/etc/nullink-master'))
        self.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        configure(self.server,self.store,self.keys)
        self.assertIs(self.server.passkeys, self.keys)
        self.thread=threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.base='http://127.0.0.1:'+str(self.server.server_port)
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join()
        super().tearDown()

class HTTPTests(HTTPFixture, unittest.TestCase):
    def test_browser_approval_http_roundtrip(self):
        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs): return None
        opener=build_opener(NoRedirect)
        with self.assertRaises(HTTPError) as response:
            opener.open(self.base+'/connect/oauth/authorize?'+urlencode(self.args()))
        self.assertEqual(response.exception.code,303)
        cookie=response.exception.headers['Set-Cookie']
        self.assertIn('Secure; HttpOnly; SameSite=Lax',cookie)
        pending=response.exception.headers['Location']
        request=parse_qs(urlsplit(pending).query)['request'][0]
        req=Request(self.base+pending,headers={'Cookie':cookie.split(';')[0]})
        with opener.open(req) as page:
            self.assertIn(request,page.read().decode())
        self.store.decide(request,True)
        with self.assertRaises(HTTPError) as approved: opener.open(req)
        target=approved.exception.headers['Location']
        self.assertTrue(target.startswith(self.redirect+'?'))
        code=parse_qs(urlsplit(target).query)['code'][0]
        token=self.store.token(self.token_args(code))
        self.assertTrue(self.store.valid(token['access_token']))
    def test_browser_origin_blocked_on_token(self):
        req=Request(self.base+'/connect/oauth/token',data=b'grant_type=x',
                    headers={'Content-Type':'application/x-www-form-urlencoded','Origin':'https://evil.example'})
        with self.assertRaises(HTTPError) as result:urlopen(req)
        self.assertEqual(result.exception.code,403)
    def test_rate_limit(self):
        for _ in range(30):
            self.server.rates.setdefault(('authorize', '127.0.0.1'), __import__('collections').deque()).append(time.monotonic())
        with self.assertRaises(HTTPError) as result:
            urlopen(self.base+'/connect/oauth/authorize?'+urlencode(self.args()))
        self.assertEqual(result.exception.code,429)
    def test_discovery(self):
        with urlopen(self.base+'/.well-known/oauth-protected-resource/connect/mcp') as r:
            self.assertEqual(json.load(r)['resource'],self.store.resource)
        with urlopen(self.base+'/.well-known/oauth-authorization-server/connect/oauth') as r:
            self.assertEqual(json.load(r)['code_challenge_methods_supported'],['S256'])
    def test_mcp_401_challenge(self):
        # Shared transport uses /mcp until application startup configures public path.
        for token in ['', 'old-admin-token']:
            req=Request(self.base+'/mcp', data=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                        headers={'Content-Type':'application/json','Authorization':'Bearer '+token})
            with self.assertRaises(HTTPError) as e: urlopen(req)
            self.assertEqual(e.exception.code,401)
            self.assertIn('oauth-protected-resource/connect/mcp',e.exception.headers['WWW-Authenticate'])
    def test_valid_oauth_mcp(self):
        token=self.store.token(self.token_args())['access_token']
        req=Request(self.base+'/mcp',data=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                    headers={'Content-Type':'application/json','Authorization':'Bearer '+token})
        with urlopen(req) as r:self.assertEqual(json.load(r)['result'],{})
    def test_registration_http(self):
        req=Request(self.base+'/connect/oauth/register',data=json.dumps({'redirect_uris':[self.redirect]}).encode(),headers={'Content-Type':'application/json'})
        with urlopen(req) as r:self.assertEqual(r.status,201)
    def test_token_http_and_duplicate_fields(self):
        args=self.token_args()
        req=Request(self.base+'/connect/oauth/token',data=urlencode(args).encode(),headers={'Content-Type':'application/x-www-form-urlencoded'})
        with urlopen(req) as r:self.assertTrue(self.store.valid(json.load(r)['access_token']))
        req=Request(self.base+'/connect/oauth/token',data=b'grant_type=x&grant_type=y',headers={'Content-Type':'application/x-www-form-urlencoded'})
        with self.assertRaises(HTTPError) as e:urlopen(req)
        self.assertEqual(e.exception.code,400)

def request_http(base, path, data=None, headers=None, xff='198.51.100.1'):
    """(status, body text, headers) without following redirects, as a client behind the local proxy."""
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs): return None
    headers = {**({'X-Forwarded-For': xff} if xff else {}), **(headers or {})}
    try:
        with build_opener(NoRedirect).open(Request(base + path, data=data, headers=headers)) as r:
            return r.status, r.read().decode(), r.headers
    except HTTPError as e:
        return e.code, e.read().decode(), e.headers


class PerClientLimitTests(HTTPFixture, unittest.TestCase):
    """One client must not use up the limits that other clients need."""
    ORIGIN = 'https://nullink.example'

    def authorize(self, xff):
        return request_http(self.base, '/connect/oauth/authorize?' + urlencode(self.args()), xff=xff)[0]

    def verify(self, xff, code='challenge_invalid'):
        with patch.object(Passkeys, 'approval_verify', side_effect=PasskeyError(code)):
            return request_http(self.base, '/connect/oauth/passkey/approve/verify', b'{}',
                                {'Content-Type': 'application/json', 'Origin': self.ORIGIN}, xff)[0]

    def test_pending_cap_per_source(self):
        cap = oauth_store.MAX_PENDING_PER_SOURCE
        # Same /64, and a forged left-hand hop: still one source.
        seen = [self.authorize(f'10.0.0.{i}, 2001:db8:1:2::{i + 1}') for i in range(cap + 2)]
        self.assertEqual(seen, [303] * cap + [400] * 2)
        self.assertEqual(self.authorize('203.0.113.9'), 303)

    def test_decided_requests_do_not_count(self):
        for approve in [True, False] * oauth_store.MAX_PENDING_PER_SOURCE:
            request, browser = self.store.authorize(self.args(), 'src')
            self.store.decide(request, approve)
            if approve: self.store.poll(request, browser)
        with patch('oauth_store.MAX_PENDING', 1):
            self.store.authorize(self.args(), 'src')
            with self.assertRaises(OAuthError): self.store.authorize(self.args(), 'other')

    def test_expired_requests_drop_their_address(self):
        self.store.authorize(self.args(), 'src', '192.0.2.1')
        with patch('oauth_store.time.time', return_value=time.time() + 700):
            self.store.authorize(self.args(), 'src', '192.0.2.2')
        with self.store.db() as db:
            self.assertEqual([r['address'] for r in db.execute('SELECT address FROM request_sources')], ['192.0.2.2'])

    def test_token_flood_does_not_block_other_clients(self):
        def token(xff):
            return request_http(self.base, '/connect/oauth/token', b'grant_type=x',
                                {'Content-Type': 'application/x-www-form-urlencoded'}, xff)[0]
        self.assertEqual({token('198.51.100.1') for _ in range(120)}, {400})
        self.assertEqual(token('198.51.100.1'), 429)
        self.assertEqual(token('198.51.100.2'), 400)
        everyone = self.server.rates[('/connect/oauth/token', None)]
        everyone.extend([time.monotonic()] * 1200)
        self.assertEqual(token('198.51.100.3'), 429)

    def test_passkey_failures_lock_only_that_client(self):
        self.assertEqual([self.verify('198.51.100.1') for _ in range(6)], [400] * 5 + [429])
        self.assertEqual(self.verify('198.51.100.2'), 400)
        self.assertEqual(len(self.server.passkey_failed[None]), 0)
        self.verify('198.51.100.2', 'verification_failed')
        self.assertEqual(len(self.server.passkey_failed[None]), 1)
        self.server.passkey_failed[None].extend([time.monotonic()] * 100)
        self.assertEqual(self.verify('198.51.100.3'), 429)

    def test_forwarded_address_ignored_from_remote_peer(self):
        handler = Handler.__new__(Handler)
        handler.client_address = ('203.0.113.5', 1)
        handler.headers = None  # must not be consulted
        self.assertEqual(handler.client_key(), '203.0.113.5')

    def test_approval_page_shows_origin_and_asks_to_compare(self):
        request, _ = self.store.authorize(self.args(), '2001:db8::/64', '2001:db8::7')
        with patch.object(Passkeys, 'credentials', return_value=[{'id': 'x'}]), \
                patch.object(Passkeys, 'available', True):
            _, page, _ = request_http(self.base, '/connect/oauth/passkey/approve?request=' + request)
        self.assertIn('2001:db8::7', page)
        self.assertIn('Started from IP', page)
        self.assertIn('Check that the Request ID above is the same', page)
        self.assertEqual(self.store.pending()[0]['address'], '2001:db8::7')

    def test_existing_database_without_sources_still_works(self):
        request, _ = self.store.authorize(self.args())
        with self.store.db() as db: db.execute('DROP TABLE request_sources')
        self.assertIsNone(Store(self.config).pending_request(request)['address'])


class ProcessTests(OAuthFixture, unittest.TestCase):
    def test_real_gateway_startup_and_tools(self):
        import os, socket, subprocess, sys
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            port=sock.getsockname()[1]
        config_path=Path(self.tmp.name)/'oauth.json'
        config_path.write_text(json.dumps(self.config))
        written=json.loads(config_path.read_text())
        self.assertEqual(written['passkey_alert_url'], '')
        self.assertTrue(os.path.normpath(written['passkeys_file']).startswith(os.path.normpath(self.tmp.name)))
        env={k: v for k, v in os.environ.items() if k != 'NULLINK_URL'}
        # A host NullAxis config must not change this count or be read from /etc.
        env.update({'MASTER_OAUTH_CONFIG':str(config_path),'MASTER_OAUTH_PORT':str(port),
                    'NULLAXIS_CONFIG':str(Path(self.tmp.name)/'nullaxis-absent.json')})
        proc=subprocess.Popen([sys.executable,'oauth_gateway.py'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            base='http://127.0.0.1:'+str(port)
            deadline=time.monotonic()+5
            while True:
                try:
                    with urlopen(base+'/.well-known/oauth-protected-resource/connect/mcp',timeout=1) as r:
                        self.assertEqual(json.load(r)['resource'],self.store.resource)
                    break
                except OSError:
                    if proc.poll() is not None or time.monotonic()>deadline:
                        self.fail('OAuth gateway did not start')
                    time.sleep(.02)
            token=self.store.token(self.token_args())['access_token']
            req=Request(base+'/connect/mcp',data=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                        headers={'Content-Type':'application/json','Authorization':'Bearer '+token})
            with urlopen(req) as r: tools=json.load(r)['result']['tools']
            names = {tool['name'] for tool in tools}
            self.assertEqual(len(tools), 20)
            self.assertTrue({'automation_backup_put', 'automation_backup_list',
                             'automation_backup_get', 'automation_backup_verify'} <= names)
            self.assertTrue(all(t['securitySchemes']==[{'type':'oauth2','scopes':[SCOPE]}] for t in tools))
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            proc.stderr.close()


class _InlineThread:
    def __init__(self, target=None, args=(), kwargs=None, daemon=None):
        self._target, self._args, self._kwargs = target, args, kwargs or {}
    def start(self):
        self._target(*self._args, **self._kwargs)


class _FakeResponse:
    status = 202
    def __enter__(self): return self
    def __exit__(self, *args): return False


class AlertIsolationTests(OAuthFixture, unittest.TestCase):
    """Owner alerts from a temp store must not touch the live passkey file or the live alert URL."""
    LIVE = 'http://127.0.0.1:8766/api/admin/oauth-alert'

    def enroll_fake(self):
        raw = base64.urlsafe_b64encode(b'credential-id').rstrip(b'=').decode()
        pub = base64.urlsafe_b64encode(b'public-key').rstrip(b'=').decode()
        Path(self.config['passkeys_file']).write_text(json.dumps(
            {'version': 1, 'credentials': [{'id': raw, 'public_key': pub}]}))

    def handler(self, keys):
        handler = Handler.__new__(Handler)
        handler.server = SimpleNamespace(oauth=self.store, passkeys=keys)
        return handler

    def test_guard_is_armed_against_live_passkeys_and_ports(self):
        oauth_guard.hits.clear()
        self.assertIs(Path.read_text, oauth_guard._read_text)
        self.assertIs(urllib.request.urlopen, oauth_guard._urlopen)
        try:
            Path(oauth_guard.LIVE_PASSKEYS).read_text()
        except FileNotFoundError:
            pass
        else:
            self.fail('guard did not stop a read of the live passkeys file')
        try:
            urllib.request.urlopen(self.LIVE)
        except OSError:
            pass
        else:
            self.fail('guard did not stop a call to the live alert port')
        self.assertEqual([kind for kind, _ in oauth_guard.hits], ['passkeys', 'url'])
        oauth_guard.hits.clear()

    def test_passkey_defaults_are_live_but_this_fixture_is_not(self):
        bare = {k: v for k, v in self.config.items() if k not in ('passkeys_file', 'passkey_alert_url')}
        bare['database'] = str(Path(self.tmp.name) / 'bare.sqlite3')
        env = {k: v for k, v in os.environ.items() if k != 'NULLINK_URL'}
        with patch.dict(os.environ, env, clear=True):
            keys = Passkeys(Store(bare))
        self.assertEqual(os.path.normpath(str(keys.file)), oauth_guard.LIVE_PASSKEYS)
        self.assertEqual(keys.alert_url, self.LIVE)
        self.assertTrue(live_owner_alert(keys.alert_url))
        isolated = Passkeys(self.store)
        self.assertEqual(isolated.alert_url, '')
        self.assertFalse(str(isolated.file).startswith('/etc/nullink-master'))

    def test_live_alert_urls(self):
        self.assertTrue(live_owner_alert(self.LIVE))
        self.assertTrue(live_owner_alert('http://localhost:8775/api/admin/oauth-alert'))
        self.assertTrue(live_owner_alert('http://[::1]:8766/api/admin/oauth-alert'))
        self.assertFalse(live_owner_alert(''))
        self.assertFalse(live_owner_alert('http://127.0.0.1:9/api/admin/oauth-alert'))
        self.assertFalse(live_owner_alert('https://nullink.example/api/admin/oauth-alert'))

    def test_production_db_path_fail_closed(self):
        cfg = Path(self.tmp.name) / 'prod-oauth.json'
        db = Path(self.tmp.name) / 'prod.sqlite3'
        cfg.write_text(json.dumps({'database': str(db)}))
        with patch('oauth_passkey.PRODUCTION_OAUTH_CONFIG', str(cfg)):
            self.assertEqual(production_db_path(), os.path.realpath(db))
            self.assertFalse(is_production_store(self.store))
        with patch('oauth_passkey.PRODUCTION_OAUTH_CONFIG', str(Path(self.tmp.name) / 'missing.json')):
            self.assertIsNone(production_db_path())
            self.assertFalse(is_production_store(self.store))
        with patch('oauth_passkey.production_db_path', return_value=os.path.realpath(self.store.path)):
            self.assertTrue(is_production_store(self.store))

    def test_alert_skipped_unless_pending_in_this_store(self):
        self.enroll_fake()
        keys = Passkeys(self.store)
        keys.alert_url = self.LIVE
        sent = []
        handler = self.handler(keys)
        request, _ = self.store.authorize(self.args())
        # Production check would allow this store, so a missing pending-row check would notify.
        with patch('oauth_passkey.production_db_path', return_value=os.path.realpath(self.store.path)), \
                patch.object(Passkeys, 'notify', lambda *a, **k: sent.append((a, k)) or True), \
                patch('oauth_gateway.threading.Thread', _InlineThread):
            handler.alert_owner('ab' * 16)
            self.store.decide(request, False)
            handler.alert_owner(request)
        self.assertEqual(sent, [])
        self.assertEqual(oauth_guard.hits, [])

    def test_live_url_skipped_for_temp_store_even_when_pending(self):
        self.enroll_fake()
        keys = Passkeys(self.store)
        keys.alert_url = self.LIVE
        request, _ = self.store.authorize(self.args())
        sent = []
        with patch('oauth_passkey.production_db_path', return_value='/var/lib/nullink-oauth/oauth.sqlite3'):
            with patch.object(Passkeys, 'notify', lambda *a, **k: sent.append('called') or True), \
                    patch('oauth_gateway.threading.Thread', _InlineThread):
                self.handler(keys).alert_owner(request)
            self.assertEqual(sent, [])
            # notify() itself refuses too, if a caller reaches the send path directly.
            self.assertFalse(keys.notify('approval', request=request, redirect_host='chatgpt.com'))
        self.assertIsNotNone(self.store.pending_request(request))
        self.assertEqual(oauth_guard.hits, [])

    def test_production_store_may_alert_a_pending_request(self):
        self.enroll_fake()
        keys = Passkeys(self.store)
        keys.alert_url = self.LIVE
        request, _ = self.store.authorize(self.args())
        sent = []
        with patch('oauth_passkey.production_db_path', return_value=os.path.realpath(self.store.path)), \
                patch.object(Passkeys, 'notify', lambda self, kind, **f: sent.append((kind, f)) or True), \
                patch('oauth_gateway.threading.Thread', _InlineThread):
            self.handler(keys).alert_owner(request)
        self.assertEqual(sent, [('approval', {'request': request, 'redirect_host': 'chatgpt.com'})])
        with patch('oauth_passkey.production_db_path', return_value=os.path.realpath(self.store.path)), \
                patch('urllib.request.urlopen', return_value=_FakeResponse()):
            self.assertTrue(keys.notify('passkey_enrolled', code='ABC123'))
        self.assertEqual(oauth_guard.hits, [])

if __name__=='__main__':unittest.main()
