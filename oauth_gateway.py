#!/usr/bin/env python3
"""OAuth-only MCP endpoint, separate from the deployed static Bearer gateway."""
import html
from collections import deque
from http import HTTPStatus
from http.cookies import SimpleCookie
import ipaddress
import json
import os
import threading
import time
from urllib.parse import parse_qs, urlsplit

import master_gateway as master
from oauth_store import Store, OAuthError, SCOPE, load_config
from oauth_passkey import Passkeys, PasskeyError, live_owner_alert, is_production_store, log_alert_skip

PASSKEY_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
               "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
PASSKEY_LIMITS = {'page': 60, 'approve/options': 20, 'approve/verify': 10, 'enroll/options': 6, 'enroll/verify': 6}
FAILURE_LIMIT, FAILURE_WINDOW = 5, 600
# Limits are per client; all clients together may use this many times as much (backstop).
GLOBAL_FACTOR = 10
GLOBAL_FAILURE_LIMIT = 100
# Failures that consumed a live server-issued challenge; only these count toward the global lockout.
LIVE_CHALLENGE_FAILURES = {'challenge_mismatch', 'unknown_credential', 'verification_failed', 'user_verification_required'}
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'oauth_passkey_static')


def et_time(ts):
    try:
        from datetime import datetime
        from zoneinfo import ZoneInfo
        return datetime.fromtimestamp(ts, ZoneInfo('America/New_York')).strftime('%I:%M %p ET').lstrip('0')
    except Exception:  # noqa: BLE001
        return time.strftime('%H:%M UTC', time.gmtime(ts))


def page(title, body, data=None):
    attrs = ''.join(' data-' + k + '="' + html.escape(str(v), quote=True) + '"' for k, v in (data or {}).items())
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta name="referrer" content="no-referrer"><title>' + html.escape(title) + '</title>'
            '<link rel="stylesheet" href="app.css"><body' + attrs + '><main>' + body + '</main>'
            '<script src="app.js"></script></body></html>')


def fields(raw):
    parsed = parse_qs(raw, keep_blank_values=True, max_num_fields=30, strict_parsing=True)
    if any(len(v) != 1 for v in parsed.values()): raise OAuthError('invalid_request')
    return {k: v[0] for k, v in parsed.items()}


class Handler(master.MasterHandler):
    def log_message(self, fmt, *args):
        # No URLs, query strings, codes, cookies, headers, or tokens in access logs.
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def _authorized(self):
        value = self.headers.get('Authorization', '')
        return value.startswith('Bearer ') and self.server.oauth.valid(value[7:].strip())

    def tool_sessions(self):
        """Session-scoped tools are only for Jinx: the OAuth client whose redirect host is chatgpt.com.

        That client is the Nullink ``chatgpt`` session. Every other token, including
        other OAuth clients and the master admin token, gets no session-scoped tools
        (NullAxis and automation backups). This does not grant, deny, or change an
        OAuth approval.
        """
        try:
            raw = self.headers.get('Authorization', '')
            if not raw.startswith('Bearer '):
                return []
            host = self.server.oauth.access_redirect_host(raw[7:].strip())
        except Exception:
            return []
        if host == 'chatgpt.com':
            return ['chatgpt']
        return []

    def _send_empty(self, status, **headers):
        if status == HTTPStatus.UNAUTHORIZED:
            headers['WWW_Authenticate'] = 'Bearer resource_metadata="' + self.server.metadata_url + '", scope="' + SCOPE + '"'
        super()._send_empty(status, **headers)

    def reply(self, status, data, content_type='application/json', headers=None, csp=None):
        body = json.dumps(data).encode() if content_type == 'application/json' else data.encode()
        self.send_response(status)
        for key, value in (headers or {}).items(): self.send_header(key, value)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Pragma', 'no-cache')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', csp or "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, url, cookie=None):
        headers = {'Location': url}
        if cookie: headers['Set-Cookie'] = cookie
        self.reply(303, '', 'text/plain', headers)

    def route(self):
        if len(self.path) > 8192: raise OAuthError('invalid_request')
        return urlsplit(self.path)

    def client_address_text(self):
        """Client IP. The forwarded address counts only from the local proxy, which appends it last."""
        peer = self.client_address[0]
        try:
            if not ipaddress.ip_address(peer).is_loopback: return peer
        except ValueError:
            return peer
        hops = [h.strip() for v in self.headers.get_all('X-Forwarded-For') or [] for h in v.split(',') if h.strip()]
        try:
            return str(ipaddress.ip_address(hops[-1].strip('[]'))) if hops else peer
        except ValueError:
            return 'unparsable'

    def client_key(self):
        """Rate-limit identity: the client IP, with IPv6 grouped by /64."""
        text = self.client_address_text()
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return text
        if addr.version == 4: return str(addr)
        if addr.ipv4_mapped: return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network((int(addr), 64), strict=False))

    @staticmethod
    def bucket(table, key, window):
        """The live timestamps for key. Call with rate_lock held."""
        oldest = time.monotonic() - window
        if len(table) > 1000:
            for stale in [k for k, times in table.items() if k != key and (not times or times[-1] < oldest)]: del table[stale]
        times = table.setdefault(key, deque())
        while times and times[0] < oldest: times.popleft()
        return times

    def limited(self, operation, limit):
        with self.server.rate_lock:
            client = self.bucket(self.server.rates, (operation, self.client_key()), 60)
            everyone = self.bucket(self.server.rates, (operation, None), 60)
            refused = len(client) >= limit or len(everyone) >= limit * GLOBAL_FACTOR
            if not refused:
                client.append(time.monotonic())
                everyone.append(time.monotonic())
        if refused: self.reply(429, {"error":"temporarily_unavailable"}, headers={"Retry-After":"60"})
        return refused

    def do_GET(self):
        try:
            url = self.route()
            oauth = self.server.oauth
            if url.path in self.server.discovery:
                self.reply(200, self.server.discovery[url.path])
            elif url.path == self.server.auth_path + '/authorize':
                if self.limited('authorize', 30): return
                request, browser = oauth.authorize(fields(url.query), self.client_key(), self.client_address_text())
                self.alert_owner(request)
                cookie = '__Secure-nullink-oauth=' + browser + '; Secure; HttpOnly; SameSite=Lax; Max-Age=600; Path=' + self.server.auth_path
                self.redirect(self.server.auth_path + '/pending?request=' + request, cookie)
            elif url.path == self.server.auth_path + '/pending':
                params = fields(url.query)
                request = params.get('request', '')
                cookie = SimpleCookie(self.headers.get('Cookie', ''))
                browser = cookie.get('__Secure-nullink-oauth')
                if not browser: raise OAuthError('invalid_request')
                target = oauth.poll(request, browser.value)
                if target:
                    self.redirect(target, '__Secure-nullink-oauth=; Secure; HttpOnly; SameSite=Lax; Max-Age=0; Path=' + self.server.auth_path)
                else:
                    page = ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
                            '<meta http-equiv="refresh" content="3"><title>Connect Nullink</title>'
                            '<h1>Approve your Nullink connection</h1><p>This connection grants full server administration through Codex.</p>'
                            '<p>On your VPS root console, inspect the pending request and approve this exact ID:</p><pre>'
                            + html.escape(request) + '</pre><p>Run <code>python3 /opt/nullink-master/oauth_store.py pending</code>, then '
                            '<code>python3 /opt/nullink-master/oauth_store.py approve REQUEST_ID</code>.</p>'
                            '<p>Approve only a connection you initiated. Do not send the request ID to an AI agent. This page returns to ChatGPT after approval.</p>'
                            + ('<p><a href="passkey/approve?request=' + html.escape(request) + '">Approve or deny with your passkey (fingerprint)</a></p>'
                               if self.server.passkeys.credentials() else '') + '</html>')
                    self.reply(200, page, 'text/html; charset=utf-8')
            elif url.path.startswith(self.server.auth_path + '/passkey/'):
                self.passkey_get(url.path[len(self.server.auth_path + '/passkey/'):], url.query)
            else:
                super().do_GET()
        except (OAuthError, ValueError, TypeError, UnicodeError):
            self.reply(400, {'error': 'invalid_request'})

    # ------------------------------------------------------------------ passkey approval
    def alert_owner(self, request):
        """Tell the owner a connection is waiting. Never approves it.

        Fail closed: skip unless this request is still pending in this store, and never
        POST the live owner URL from any database other than the production OAuth DB.
        """
        keys = self.server.passkeys
        if not keys.credentials(): return  # nothing enrolled: console-only flow, unchanged
        row = self.server.oauth.pending_request(request)
        if not row:
            log_alert_skip('request is not pending in this store')
            return
        if live_owner_alert(keys.alert_url) and not is_production_store(self.server.oauth):
            log_alert_skip('store is not the production oauth database')
            return
        host = urlsplit(row.get('redirect', '')).hostname or ''
        threading.Thread(target=keys.notify, args=('approval',), kwargs={'request': request, 'redirect_host': host},
                         daemon=True).start()

    def passkey_get(self, name, query):
        if self.limited('passkey/page', PASSKEY_LIMITS['page']): return
        if name in ('app.js', 'app.css'):
            with open(os.path.join(STATIC, name), encoding='utf-8') as fh: body = fh.read()
            kind = 'text/javascript; charset=utf-8' if name.endswith('.js') else 'text/css; charset=utf-8'
            return self.reply(200, body, kind, csp=PASSKEY_CSP)
        keys = self.server.passkeys
        if name == 'enroll':
            body = ('<h1>Enroll your Nullink passkey</h1><p>This registers a passkey on this phone for approving Nullink '
                    'connections. Only continue if you just ran <code>enroll-passkey</code> on your root console.</p>'
                    '<button id="enroll" class="approve">Create passkey</button><p id="status" role="status"></p>')
            return self.reply(200, page('Enroll Nullink passkey', body, {'mode': 'enroll'}), 'text/html; charset=utf-8', csp=PASSKEY_CSP)
        if name != 'approve': return self.reply(404, {'error': 'not_found'})
        request = fields(query).get('request', '') if query else ''
        row = self.server.oauth.pending_request(request)
        if not row:
            body = '<h1>Nothing to approve</h1><p>This connection request is no longer pending (approved, denied or expired).</p>'
            return self.reply(200, page('Nullink connection', body), 'text/html; charset=utf-8', csp=PASSKEY_CSP)
        redirect = urlsplit(row['redirect'])
        host = redirect.hostname or ''
        warn = host != 'chatgpt.com'
        left = max(0, int((row['expires'] - time.time()) // 60))
        body = ('<h1>Approve Nullink connection?</h1>'
                '<p class="danger">Scope: <strong>full admin</strong> (nullink:admin). This grants full server administration through Codex.</p>'
                '<dl><dt>Returns to</dt><dd class="' + ('warn' if warn else 'host') + '">' + html.escape(host)
                + (' &mdash; NOT chatgpt.com, deny unless you expected this' if warn else '') + '</dd>'
                '<dt>Redirect</dt><dd class="small">' + html.escape(row['redirect']) + '</dd>'
                '<dt>Client id</dt><dd class="small">' + html.escape(row['client']) + '</dd>'
                '<dt>Request</dt><dd class="small">' + html.escape(row['id']) + '</dd>'
                '<dt>Started</dt><dd>' + html.escape(et_time(row['created'])) + '</dd>'
                '<dt>Started from IP</dt><dd class="small">' + html.escape(row['address'] or 'unknown') + '</dd>'
                '<dt>Expires</dt><dd>' + html.escape(et_time(row['expires'])) + ' (in ' + str(left) + ' min)</dd></dl>')
        if not keys.credentials():
            body += ('<p>No passkey is enrolled yet. Approve from the root console with '
                     '<code>oauth_store.py approve</code>, or enroll a passkey first.</p>')
        elif not keys.available:
            body += '<p>Passkey support is not installed on the server. Use the root console.</p>'
        else:
            body += ('<p>Approve only a connection you started yourself. Check that the Request ID above is the same as the one '
                     'in the browser where you started it. If you cannot see that page, deny.</p>'
                     '<div class="buttons"><button id="approve" class="approve">Approve with fingerprint</button>'
                     '<button id="deny" class="deny">Deny</button></div><p id="status" role="status"></p>')
        return self.reply(200, page('Approve Nullink connection', body, {'mode': 'approve', 'request': row['id']}),
                          'text/html; charset=utf-8', csp=PASSKEY_CSP)

    def passkey_locked(self):
        with self.server.rate_lock:
            return (len(self.bucket(self.server.passkey_failed, self.client_key(), FAILURE_WINDOW)) >= FAILURE_LIMIT
                    or len(self.bucket(self.server.passkey_failed, None, FAILURE_WINDOW)) >= GLOBAL_FAILURE_LIMIT)

    def passkey_failure(self, code):
        with self.server.rate_lock:
            self.bucket(self.server.passkey_failed, self.client_key(), FAILURE_WINDOW).append(time.monotonic())
            if code in LIVE_CHALLENGE_FAILURES:
                self.bucket(self.server.passkey_failed, None, FAILURE_WINDOW).append(time.monotonic())

    def passkey_post(self, name):
        if name not in PASSKEY_LIMITS or name == 'page': return self.reply(404, {'error': 'not_found'})
        if self.limited('passkey/' + name, PASSKEY_LIMITS[name]): return
        # Browser-only endpoints: same-origin fetch from the passkey page, JSON body.
        if self.headers.get('Origin') != self.server.passkeys.origin: return self.reply(403, {'error': 'origin'})
        if name.endswith('/verify') and self.passkey_locked():
            return self.reply(429, {'error': 'too_many_failures'}, headers={'Retry-After': str(FAILURE_WINDOW)})
        size = int(self.headers.get('Content-Length', '0'))
        if not 0 < size <= 32768 or self.headers.get('Transfer-Encoding'): return self.reply(400, {'error': 'invalid_request'})
        if self.headers.get('Content-Type', '').split(';')[0].strip() != 'application/json':
            return self.reply(415, {'error': 'invalid_request'})
        args = json.loads(self.rfile.read(size))
        if not isinstance(args, dict): raise OAuthError('invalid_request')
        keys = self.server.passkeys
        try:
            if name == 'approve/options': result = keys.approval_options(args.get('request'), args.get('decision'))
            elif name == 'approve/verify': result = keys.approval_verify(args.get('request'), args.get('decision'), args.get('credential'))
            elif name == 'enroll/options': result = keys.enrollment_options(args.get('token'))
            else: result = keys.enrollment_verify(args.get('token'), args.get('credential'))
        except PasskeyError as exc:
            if name.endswith('/verify') or exc.code == 'enrollment_invalid': self.passkey_failure(exc.code)
            return self.reply(exc.status, {'error': exc.code})
        return self.reply(200, result)

    def do_POST(self):
        try:
            path = self.route().path
            oauth = self.server.oauth
            if path.startswith(self.server.auth_path + '/passkey/'):
                return self.passkey_post(path[len(self.server.auth_path + '/passkey/'):])
            if path not in [self.server.auth_path + suffix for suffix in ['/register', '/token', '/revoke']]:
                return super().do_POST()
            if self.limited(path, 120): return
            # Back-channel OAuth endpoints are not browser form endpoints.
            if self.headers.get('Origin'): return self.reply(403, {'error': 'invalid_request'})
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 16384 or self.headers.get('Transfer-Encoding'):
                return self.reply(400, {'error': 'invalid_request'})
            raw = self.rfile.read(size)
            content_type = self.headers.get('Content-Type', '').split(';')[0].strip()
            if path.endswith('/register'):
                if content_type != 'application/json': return self.reply(415, {'error':'invalid_request'})
                args = json.loads(raw)
                if not isinstance(args, dict): raise OAuthError('invalid_request')
                result = oauth.register(args)
                return self.reply(201, result)
            if content_type != 'application/x-www-form-urlencoded': return self.reply(415, {'error':'invalid_request'})
            args = fields(raw.decode())
            if path.endswith('/token'): return self.reply(200, oauth.token(args))
            oauth.revoke(args.get('token', ''), args.get('client_id'))
            return self.reply(200, {})
        except OAuthError as exc:
            self.reply(400, {'error': exc.code})
        except (ValueError, TypeError, UnicodeError):
            self.reply(400, {'error': 'invalid_request'})


def configure(server, oauth, passkeys=None):
    server.oauth = oauth
    server.passkeys = passkeys or Passkeys(oauth)
    server.rate_lock = threading.Lock()
    server.rates = {}
    server.passkey_failed = {}
    issuer, resource = urlsplit(oauth.issuer), urlsplit(oauth.resource)
    server.auth_path = issuer.path
    origin = issuer.scheme + '://' + issuer.netloc
    protected_path = '/.well-known/oauth-protected-resource' + resource.path
    server.metadata_url = origin + protected_path
    server.discovery = {
        protected_path: oauth.protected(),
        '/.well-known/oauth-authorization-server' + issuer.path: oauth.metadata(),
        issuer.path + '/.well-known/oauth-authorization-server': oauth.metadata(),
    }


def main():
    os.umask(0o077)
    oauth = Store({'audit_to_stderr': True, **load_config()})
    master.transport.MCP_PATH = urlsplit(oauth.resource).path
    old_call = master.transport.adapter.tool_call
    names = {t['name'] for t in master.TOOLS}
    master.transport.adapter.TOOLS += master.TOOLS
    # OAuth applies to every tool on this endpoint, including legacy messaging.
    for tool in master.transport.adapter.TOOLS:
        tool['securitySchemes'] = [{'type':'oauth2', 'scopes':[SCOPE]}]
    master.transport.adapter.tool_call = lambda name, args: master.call_worker(name, args) if name in names else old_call(name, args)
    with master.transport.ThreadingHTTPServer(('127.0.0.1', int(os.environ.get('MASTER_OAUTH_PORT', '8769'))), Handler) as server:
        configure(server, oauth)
        server.serve_forever()


if __name__ == '__main__': main()
