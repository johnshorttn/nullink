"""Fail oauth tests that read the live passkey file or call a production localhost port."""
import os
from pathlib import Path
from urllib.parse import urlsplit
import urllib.request

LIVE_PASSKEYS = '/etc/nullink-master/passkeys.json'
LIVE_PORTS = (8766, 8775)
hits = []
_installed = False
_real_read_text = Path.read_text
_real_urlopen = urllib.request.urlopen


def _read_text(self, *args, **kwargs):
    if os.path.normpath(str(self)) == LIVE_PASSKEYS:
        hits.append(('passkeys', str(self)))
        raise FileNotFoundError(LIVE_PASSKEYS)
    return _real_read_text(self, *args, **kwargs)


def _urlopen(req, *args, **kwargs):
    url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    parts = urlsplit(url)
    host = (parts.hostname or '').lower()
    if host in ('127.0.0.1', 'localhost', '::1') and parts.port in LIVE_PORTS:
        hits.append(('url', url))
        raise OSError('blocked test call to a live localhost port')
    return _real_urlopen(req, *args, **kwargs)


def install():
    global _installed
    hits.clear()
    if _installed:
        return
    Path.read_text = _read_text
    urllib.request.urlopen = _urlopen
    _installed = True


def remove():
    global _installed
    Path.read_text = _real_read_text
    urllib.request.urlopen = _real_urlopen
    _installed = False


def assert_clean():
    if hits:
        raise AssertionError(
            'oauth tests touched the live passkey file or a production localhost port: ' + repr(hits))
