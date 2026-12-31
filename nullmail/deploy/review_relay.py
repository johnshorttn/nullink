#!/usr/bin/env python3
"""Root oneshot relay between Nullmail's sandboxed review queue and the Morc review area.

  Nullmail (sandboxed) : /var/lib/nullmail/app/mail-review/{requests,verdicts,processed}
  Morc review area     : /opt/nullink/data/mail-review/{requests,verdicts,processed}

Requests (json + eml) are copied to the Morc area (owner morc, 0600) and announced in the
Nullink *morc* room (never deepseek) when a token file is provisioned. Verdicts written by
Morc are copied back for Nullmail. Message text is never logged or posted; only the id,
sender domain, subject length and finding kinds.

This runs as root while both queues are writable by less-trusted users (nullmail, morc), so
nothing in them is reached by path: directories are opened one component at a time without
following symlinks, and all file access is relative to those descriptors. Sources must be
regular files; destinations are new files renamed into place. The log is root-only.
"""
import contextlib, json, os, pwd, re, secrets, shutil, stat, sys, time, urllib.request
from pathlib import Path

SRC = Path('/var/lib/nullmail/app/mail-review'); DST = Path('/opt/nullink/data/mail-review')
TOKEN = Path('/opt/nullink/secrets/NULLINK_TOKEN_mailreview.txt'); API = 'http://127.0.0.1:8766/api/messages'; ROOM = 'morc'
LOG = Path('/var/log/nullmail-review/relay.log')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,99}\.json')

def own(fd, user, mode=0o600):
    pw = pwd.getpwnam(user); os.fchown(fd, pw.pw_uid, pw.pw_gid); os.fchmod(fd, mode)

@contextlib.contextmanager
def open_dir(path, create=False):
    """Yield a descriptor for an absolute directory; a symlink in any component is an error."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        for part in Path(path).parts[1:]:
            if create:
                with contextlib.suppress(FileExistsError): os.mkdir(part, 0o755, dir_fd=fd)
            child = os.open(part, flags, dir_fd=fd); os.close(fd); fd = child
        yield fd
    finally: os.close(fd)

def open_source(name, dir_fd):
    """Open an untrusted queue file for reading. Extra hard links are refused as well as symlinks."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd); raise PermissionError('Not a plain regular file')
    return os.fdopen(fd, 'rb')

def deliver(src, name, dir_fd, user):
    """Copy an open source to dir_fd/name through a new file; rename replaces a planted symlink."""
    tmp = '.tmp-' + secrets.token_hex(12)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, 'wb') as out: shutil.copyfileobj(src, out); out.flush(); own(out.fileno(), user)
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with contextlib.suppress(FileNotFoundError): os.unlink(tmp, dir_fd=dir_fd)
        raise

def queued(dir_fd): return sorted(n for n in os.listdir(dir_fd) if NAME.fullmatch(n))

def log(line):
    line = time.strftime('%Y-%m-%dT%H:%M:%S%z ') + line
    try:
        with open_dir(LOG.parent, create=True) as d:
            os.fchmod(d, 0o700)
            fd = os.open(LOG.name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=d)
            with os.fdopen(fd, 'a') as f: f.write(line + '\n')
    except OSError: print(line, file=sys.stderr)  # e.g. read-only /var/log in the unit; keep it in the journal

def notify(req):
    if ROOM == 'deepseek': raise SystemExit('refusing deepseek room')
    kinds = sorted({f['kind'] for f in req.get('findings', [])})
    text = ('Nullmail review request %s: email from %s with %s. Static review only, nothing runs. Files: %s/requests/%s.json (+ .eml). '
            'Write verdict JSON to %s/verdicts/%s.json with format nullmail-review/1, verdict clean|suspicious|malicious and a reason.') % (
            req['request_id'], (str(req.get('from', '')).rsplit('@', 1)[-1].strip('> ') or 'unknown'), ', '.join(kinds) or 'script findings',
            DST, req['request_id'], DST, req['request_id'])
    if not TOKEN.exists(): return 'queued (no morc-room token provisioned; notification pending)'
    token = TOKEN.read_text().strip()
    r = urllib.request.Request(API, data=json.dumps({'session_id': ROOM, 'text': text}).encode(), method='POST',
                               headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token})
    with urllib.request.urlopen(r, timeout=15) as resp: return 'notified morc room (HTTP %d)' % resp.status

def relay_request(name, src, src_done, dst):
    rid = name[:-len('.json')]; eml_name = rid + '.eml'
    with contextlib.ExitStack() as files:
        # Validate both files before copying either one.
        request = files.enter_context(open_source(name, src))
        try: req = json.loads(request.read(200000))
        except (ValueError, RecursionError): return
        request.seek(0)
        try: eml = files.enter_context(open_source(eml_name, src))
        except FileNotFoundError: eml = None
        if eml: deliver(eml, eml_name, dst, 'morc')
        deliver(request, name, dst, 'morc')
    try: status = notify(req)
    except Exception as e: status = 'notify failed: ' + type(e).__name__
    log('request %s relayed; %s' % (rid, status))
    os.replace(name, name + '.relayed', src_dir_fd=src, dst_dir_fd=src_done)
    if eml: os.replace(eml_name, eml_name, src_dir_fd=src, dst_dir_fd=src_done)

def relay_verdict(name, src, src_done, dst):
    with open_source(name, src) as verdict: deliver(verdict, name, dst, 'nullmail')
    os.replace(name, name, src_dir_fd=src, dst_dir_fd=src_done); log('verdict %s returned to Nullmail' % name[:-len('.json')])

def main():
    with contextlib.ExitStack() as dirs:
        opened = lambda path, create=False: dirs.enter_context(open_dir(path, create))
        own(opened(DST, True), 'morc', 0o700)
        morc = {sub: opened(DST / sub, True) for sub in ('requests', 'verdicts', 'processed')}
        for fd in morc.values(): own(fd, 'morc', 0o700)
        try: mail = {sub: opened(SRC / sub) for sub in morc}
        except FileNotFoundError: return 0
        for relay, src, src_done, dst in ((relay_request, mail['requests'], mail['processed'], morc['requests']),
                                          (relay_verdict, morc['verdicts'], morc['processed'], mail['verdicts'])):
            for name in queued(src):
                # One unsafe or broken entry must not block the rest of the queue.
                try: relay(name, src, src_done, dst)
                except OSError as e: log('%s %s refused: %s' % (relay.__name__, name, type(e).__name__))
    return 0

if __name__ == '__main__': sys.exit(main())
