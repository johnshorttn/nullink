#!/usr/bin/env python3
"""Private, single-runner Codex job service. Standard library only, Linux."""
import fcntl
import hashlib
import json
import re
import socket
import struct
import os
from pathlib import Path
import selectors
import signal
import socketserver
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager

MAX_REQUEST = 262144
TERMINAL = {'succeeded', 'failed', 'cancelled', 'timed_out', 'interrupted'}
OPEN = ('queued', 'held', 'running', 'cancelling')
# Nullink job queue gate (2026-12-12, John approved going live): for gated projects (NBiS) the job queue
# (nullink-jobq.service) fronts this worker. Mode file: direct | shadow | queue.
#   direct  unchanged behaviour
#   shadow  the queue records each job; this worker still runs it right away
#   queue   the job is created 'held'; it runs only after the Codex adapter (this worker's own uid,
#           holding Codex's queue lease) calls queue_release. If the queue cannot take the job, the
#           job falls back to the direct path (never silently stuck). Exception: a lead submission is
#           refused instead, because it must never run outside the queue.
# Rollback: write 'direct' to the mode file (nullink-jobq-mode direct also releases held jobs).
SAFE_TITLE = re.compile(r"^[A-Za-z0-9 .,:;()/#'_+-]{1,80}$")


def _title(job_id, prompt):
    first = ' '.join((prompt.strip().splitlines() or [''])[0].split())[:80]
    return first if SAFE_TITLE.match(first or '') and not re.search(r'(?i)(key|token|secret|password|bearer)', first)         else 'NBiS job ' + job_id[:8]


class Worker:
    # A runner error is retried with these delays (seconds). After the last one the process exits
    # non-zero, so systemd restarts it and __init__ marks the unfinished job interrupted.
    RETRY_DELAYS = (1, 2, 4, 8)

    def __init__(self, config):
        self.config = config
        self.state = Path(config['state_dir'])
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lockfile = open(self.state / 'worker.lock', 'a')
        try:
            fcntl.flock(self.lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.lockfile.close()
            raise
        self.db = sqlite3.connect(self.state / 'jobs.sqlite3', check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.failed = False         # the runner gave up
        self.on_failed = None       # called once, from the runner thread, when it gives up
        self.unrecorded = None      # (job, state, output, exit_code) whose final write has not committed yet
        self.db.executescript('''
          CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY, project TEXT, prompt TEXT, parent TEXT,
            state TEXT, created REAL, updated REAL, session TEXT,
            output TEXT DEFAULT '', exit_code INTEGER, request_key TEXT UNIQUE);
          CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY, at REAL, action TEXT, job TEXT);
        ''')
        cols = {r[1] for r in self.db.execute('PRAGMA table_info(jobs)')}
        if 'runner' not in cols:
            self.db.execute("ALTER TABLE jobs ADD COLUMN runner TEXT NOT NULL DEFAULT 'codex'")
        if 'submitted_by' not in cols:
            self.db.execute("ALTER TABLE jobs ADD COLUMN submitted_by TEXT NOT NULL DEFAULT ''")
        self.db.execute("UPDATE jobs SET state='interrupted', updated=? WHERE state IN ('running','cancelling')", (time.time(),))
        self.db.commit()

    def close(self):
        self.db.close()
        self.lockfile.close()

    def project(self, name):
        if name not in self.config['projects']:
            raise ValueError('Unknown project')
        path = Path(self.config['projects'][name]).resolve(strict=True)
        if not path.is_dir():
            raise ValueError('Project is not a directory')
        return str(path)

    def gate_mode(self, project):
        gate = self.config.get('queue_gate') or {}
        if project not in gate.get('projects', []):
            return 'direct'
        try:
            mode = Path(gate.get('mode_file', '/etc/nullink-jobq/nbis-mode')).read_text().strip()
        except OSError:
            return 'direct'
        return mode if mode in ('shadow', 'queue') else 'direct'

    def queue_call(self, obj, timeout=3.0):
        path = (self.config.get('queue_gate') or {}).get('socket', '/run/nullink-jobq/jobq.sock')
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect(path)
                s.sendall((json.dumps(obj) + '\n').encode())
                line = s.makefile('rb').readline(65536)
            return json.loads(line or b'{}')
        except (OSError, ValueError):
            return {'ok': False, 'error': 'queue_unreachable'}

    def notify_shadow(self, job, event, state=''):
        if self.gate_mode(job['project']) == 'shadow':
            self.queue_call({'op': 'master_event', 'master_job_id': job['id'], 'event': event, 'master_state': state}, 2.0)

    def audit(self, action, job=''):
        self.db.execute('INSERT INTO audit(at,action,job) VALUES(?,?,?)', (time.time(), action, job))

    def get(self, job_id):
        row = self.db.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
        if row is None:
            raise ValueError('Unknown job')
        return dict(row)

    @staticmethod
    def public(row):
        return {k: v for k, v in row.items() if k not in ('prompt', 'request_key')}

    def submit(self, args, parent=None, lead=None):
        prompt = args.get('prompt')
        if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 24000:
            raise ValueError('prompt must contain 1-24000 characters')
        project = args.get('project')
        session = None
        if parent:
            old = self.get(parent)
            if old['state'] not in TERMINAL or not old['session']:
                raise ValueError('Reply requires a finished job with a Codex session')
            project, session = old['project'], old['session']
        self.project(project)
        key = args.get('request_key')
        if not isinstance(key, str) or not 1 <= len(key) <= 128:
            raise ValueError('request_key is required (1-128 characters)')
        existing = self.db.execute('SELECT * FROM jobs WHERE request_key=?', (key,)).fetchone()
        if existing:
            if (existing['prompt'], existing['project'], existing['parent']) != (prompt, project, parent) or \
                    (lead is not None and (existing['runner'], existing['submitted_by']) != lead):
                raise ValueError('request_key already used for a different task')
            return self.public(dict(existing))
        if self.db.execute("SELECT count(*) FROM jobs WHERE state IN ('queued','held','running','cancelling')").fetchone()[0] >= 20:
            raise ValueError('Job queue is full')
        runner, submitted_by = 'codex', ''
        if lead is not None:
            runner, submitted_by = lead
            if runner not in ('codex', 'cursor'):
                raise ValueError('runner must be codex or cursor')
            if project != 'nbis':
                raise ValueError('lead submission is only for the nbis project')
        job = uuid.uuid4().hex
        now = time.time()
        state, mode = 'queued', self.gate_mode(project)
        if lead is not None and mode != 'queue':
            raise ValueError('lead submission needs the NBiS queue gate in queue mode')
        if mode != 'direct':
            test = 'e2e' if key.startswith('jobq-test-e2e-') else ('simulate_limit' if key.startswith('jobq-test-limit-') else '')
            r = self.queue_call({'op': 'intake', 'master_job_id': job, 'project': project, 'mode': mode,
                                 'title': _title(job, prompt), 'prompt_hash': hashlib.sha256(prompt.encode()).hexdigest(),
                                 'test_kind': test, 'via': 'lead-submit' if lead is not None else 'master-gateway',
                                 'submitted_by': submitted_by, 'runner': runner})
            if mode == 'queue':
                if r.get('ok'):
                    state = 'held'
                elif lead is not None:
                    self.audit('queue_intake_failed_refused')  # no job id: the progress feed looks up every id it sees
                    self.db.commit()
                    raise ValueError('queue intake failed (' + str(r.get('error') or 'no answer')[:64] + '); lead job not created')
                else:
                    self.audit('queue_intake_failed_direct', job)
        self.db.execute('INSERT INTO jobs(id,project,prompt,parent,state,created,updated,session,request_key,runner,submitted_by) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                        (job, project, prompt, parent, state, now, now, session, key, runner, submitted_by))
        self.audit('submit', job)
        if state == 'held':
            self.audit('queue_hold', job)
        self.db.commit()
        return self.public(self.get(job))

    def call(self, name, args, peer_uid=None):
        if not isinstance(args, dict):
            raise ValueError('arguments must be an object')
        if name == 'jobq_lead_submit':
            # Only the job queue service may relay a lead submission (peer uid check).
            import pwd
            try:
                q_uid = pwd.getpwnam(self.config.get('jobq_user', 'nullink-jobq')).pw_uid
            except KeyError:
                q_uid = None
            if peer_uid is None or q_uid is None or peer_uid != q_uid:
                raise ValueError('jobq_lead_submit is only for the job queue service')
            sub, runner = args.get('submitted_by'), args.get('runner', 'codex')
            if not isinstance(sub, str) or not re.fullmatch(r'[a-z0-9_.-]{1,64}', sub or ''):
                raise ValueError('submitted_by is required')
            with self.lock:
                return self.submit(args, None, (runner, sub))
        if name in ('queue_release', 'queue_release_all'):
            # Only this worker's own uid (the Codex queue adapter runs as nullink-codex) may release.
            if peer_uid is None or peer_uid != os.getuid():
                raise ValueError('queue_release is only for the queue adapter')
            with self.lock:
                if name == 'queue_release_all':
                    rows = [r['id'] for r in self.db.execute("SELECT id FROM jobs WHERE state='held'")]
                    for jid in rows:
                        self.db.execute("UPDATE jobs SET state='queued', updated=? WHERE id=?", (time.time(), jid))
                        self.audit('queue_release_all', jid)
                    self.db.commit()
                    return {'released': rows}
                job = self.get(args['job_id'])
                if job['state'] == 'held':
                    self.db.execute("UPDATE jobs SET state='queued', updated=? WHERE id=?", (time.time(), job['id']))
                    self.audit('queue_release', job['id'])
                    self.db.commit()
                return self.public(self.get(job['id']))
        with self.lock:
            if name == 'master_capabilities':
                return {'version': '1.0', 'projects': list(self.config['projects']),
                        'services': self.config.get('services', []),
                        'sandbox': self.config.get('sandbox', 'workspace-write'),
                        'timeout_seconds': self.config.get('timeout_seconds', 1800),
                        'concurrency': 1, 'reply_mode': 'resume finished session',
                        'uid': os.getuid()}
            if name == 'agent_start_task':
                return self.submit(args)
            if name == 'agent_reply':
                return self.submit(args, args['job_id'])
            if name == 'agent_task_status':
                return self.public(self.get(args['job_id']))
            if name == 'agent_list_tasks':
                return [self.public(dict(r)) for r in self.db.execute('SELECT * FROM jobs ORDER BY created DESC LIMIT 50')]
            if name == 'agent_cancel_task':
                job = self.get(args['job_id'])
                state = 'cancelled' if job['state'] in ('queued', 'held') else 'cancelling'
                if job['state'] not in TERMINAL:
                    self.db.execute('UPDATE jobs SET state=?, updated=? WHERE id=?', (state, time.time(), job['id']))
                    self.audit('cancel', job['id'])
                    self.db.commit()
                return self.public(self.get(job['id']))
            if name == 'master_audit':
                return [dict(r) for r in self.db.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 100')]
        if name == 'repo_status':
            cwd = self.project(args['project'])
            return self.command(['git', '-c', 'core.fsmonitor=false', '-C', cwd, 'status', '--porcelain=v1', '--branch'])
        if name == 'service_status':
            service = args.get('service')
            if service not in self.config.get('services', []):
                raise ValueError('Unknown service')
            return self.command(['systemctl', 'show', service, '--property=Id,ActiveState,SubState,MainPID,Result'])
        if name == 'server_status':
            import shutil
            disk = shutil.disk_usage(self.state)
            return {'hostname': os.uname().nodename, 'load': os.getloadavg(),
                    'disk_free_bytes': disk.free, 'disk_total_bytes': disk.total,
                    'codex_executable_exists': Path(self.config['codex_bin']).is_file()}
        raise ValueError('Unknown tool')

    @staticmethod
    def command(argv):
        # Fixed diagnostics only. No shell, user flags, hooks, or arbitrary paths.
        with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              start_new_session=True, env={**os.environ, 'GIT_OPTIONAL_LOCKS': '0'}) as proc:
            output = bytearray()
            sel = selectors.DefaultSelector()
            sel.register(proc.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + 10
            while sel.get_map():
                if time.monotonic() > deadline or len(output) >= 32768:
                    try: os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError: pass
                    break
                for key, _ in sel.select(0.1):
                    chunk = os.read(key.fileobj.fileno(), 4096)
                    if not chunk: sel.unregister(key.fileobj)
                    else: output.extend(chunk)
            sel.close()
            proc.wait()
            return {'exit_code': proc.returncode, 'output': bytes(output[:32768]).decode(errors='replace')}

    def argv(self, job):
        if job.get('runner') == 'cursor':
            # Cursor runner (wired; the launcher refuses while cursor is disabled in submit.json)
            return [self.config.get('cursor_bin', '/usr/local/lib/nwis/cursor-dispatch')]
        argv = [self.config['codex_bin'], '--sandbox', self.config.get('sandbox', 'workspace-write'),
                '--ask-for-approval', 'never', 'exec']
        if job['parent']:
            argv += ['resume', '--json', job['session'], '-']
        else:
            argv += ['--json', '-']
        return argv

    @contextmanager
    def tx(self):
        """Commit, or roll back before the lock is released so no other thread commits half a change."""
        with self.lock:
            try:
                yield
                self.db.commit()
            except BaseException:
                try: self.db.rollback()
                except sqlite3.Error: pass
                raise

    def write(self, job, **fields):
        """One UPDATE inside the caller's tx()."""
        fields['updated'] = time.time()
        self.db.execute('UPDATE jobs SET ' + ','.join(k+'=?' for k in fields) + ' WHERE id=?', (*fields.values(), job))

    def update(self, job, **fields):
        with self.tx():
            self.write(job, **fields)

    def record_final(self):
        """Write the finished job's final state. Kept in self.unrecorded until it commits, so a retry
        after a database error records the real outcome before another job starts."""
        job, state, output, exit_code = self.unrecorded
        with self.tx():
            if self.get(job['id'])['state'] == 'cancelling': state = 'cancelled'
            self.write(job['id'], state=state, output=output, exit_code=exit_code)
            self.audit(state, job['id'])
        self.unrecorded = None
        self.notify_shadow(job, 'finished', state)

    def run_one(self):
        if self.unrecorded: self.record_final()
        with self.tx():
            row = self.db.execute("SELECT * FROM jobs WHERE state='queued' ORDER BY created LIMIT 1").fetchone()
            if row is None: return False
            job = dict(row)
            self.write(job['id'], state='running')
            self.audit('start', job['id'])
        self.notify_shadow(job, 'started')
        proc = None
        output = ''
        pending = b''
        total = 0
        state = 'failed'
        sel = selectors.DefaultSelector()
        try:
            env = {k: v for k, v in os.environ.items() if not k.startswith(('NULLINK_', 'MASTER_'))}
            proc = subprocess.Popen(self.argv(job), cwd=self.project(job['project']), env=env,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  start_new_session=True)
            os.set_blocking(proc.stdin.fileno(), False)
            prompt = memoryview(job['prompt'].encode())
            sel.register(proc.stdin, selectors.EVENT_WRITE)
            sel.register(proc.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + self.config.get('timeout_seconds', 1800)
            while sel.get_map():
                with self.lock: cancelled = self.get(job['id'])['state'] == 'cancelling'
                if cancelled or self.stop.is_set() or time.monotonic() >= deadline:
                    state = 'cancelled' if cancelled else ('interrupted' if self.stop.is_set() else 'timed_out')
                    break
                for key, _ in sel.select(0.1):
                    if key.fileobj is proc.stdin:
                        try: prompt = prompt[os.write(proc.stdin.fileno(), prompt):]
                        except BrokenPipeError: prompt = memoryview(b'')
                        if not prompt:
                            sel.unregister(proc.stdin)
                            proc.stdin.close()
                        continue
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if not chunk:
                        sel.unregister(proc.stdout)
                        continue
                    total += len(chunk)
                    if total > self.config.get('max_output_bytes', 2097152):
                        raise ValueError('Job output limit exceeded')
                    pending += chunk
                    for line in pending.split(b'\n')[:-1]:
                        try:
                            event = json.loads(line)
                            if event.get('type') == 'thread.started':
                                session = event.get('thread_id', '')
                                # Reject flags or arbitrary values before passing a saved ID to CLI.
                                uuid.UUID(session)
                                self.update(job['id'], session=session)
                        except (ValueError, AttributeError, TypeError): pass
                    pending = pending.split(b'\n')[-1]
                    if len(pending) > 65536: pending = b''
                    output = (output + chunk.decode(errors='replace'))[-32768:]
                    self.update(job['id'], output=output)
            else:
                # EOF can precede process exit. Keep cancellation/timeout responsive.
                while proc.poll() is None and time.monotonic() < deadline and not self.stop.is_set():
                    with self.lock: cancelled = self.get(job['id'])['state'] == 'cancelling'
                    if cancelled: break
                    self.stop.wait(0.1)
                if cancelled: state = 'cancelled'
                elif self.stop.is_set(): state = 'interrupted'
                elif proc.poll() is None: state = 'timed_out'
                else: state = 'succeeded' if proc.returncode == 0 else 'failed'
            # Kill remaining descendants, including on normal parent exit.
            try: os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            proc.wait()
        except Exception as exc:
            if proc:
                try: os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError: pass
                proc.wait()
            output = (output + '\n' + type(exc).__name__ + ': ' + str(exc))[-32768:]
        finally:
            if proc:
                for stream in (proc.stdin, proc.stdout):
                    if stream and not stream.closed: stream.close()
            sel.close()
        self.unrecorded = (job, state, output, proc.returncode if proc else None)
        self.record_final()
        return True

    def loop(self):
        errors = 0
        while not self.stop.is_set():
            try:
                busy = self.run_one()
            except Exception as exc:
                errors += 1
                give_up = errors > len(self.RETRY_DELAYS)
                print(f'runner error {errors} ({type(exc).__name__}: {exc}); ' + ('giving up' if give_up else 'will retry'),
                      file=sys.stderr, flush=True)
                if give_up:
                    self.failed = True
                    if self.on_failed: self.on_failed()
                    return
                self.stop.wait(self.RETRY_DELAYS[errors - 1])
                continue
            errors = 0
            if not busy: self.stop.wait(0.2)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(15)
        try:
            raw = self.rfile.readline(MAX_REQUEST + 1)
            if len(raw) > MAX_REQUEST or not raw.endswith(b'\n'):
                raise ValueError('Request too large or incomplete')
            request = json.loads(raw)
            try:
                cred = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
                peer = struct.unpack('3i', cred)[1]
            except OSError:
                peer = None
            result = {'result': self.server.worker.call(request['name'], request.get('arguments', {}), peer)}
        except Exception as exc:
            result = {'error': str(exc)}
        self.wfile.write(json.dumps(result).encode() + b'\n')


def main():
    os.umask(0o077)
    with open(os.environ.get('MASTER_CONFIG', '/etc/nullink-master/config.json')) as f:
        config = json.load(f)
    worker = Worker(config)
    path = config.get('socket', '/run/nullink-master/worker.sock')
    Path(path).unlink(missing_ok=True)
    # Local socket group is the admin gateway boundary; never expose this over TCP.
    with socketserver.ThreadingUnixStreamServer(path, Handler) as server:
        server.worker = worker
        os.chmod(path, 0o660)
        def shutdown():
            worker.stop.set()
            threading.Thread(target=server.shutdown, daemon=True).start()
        worker.on_failed = shutdown
        runner = threading.Thread(target=worker.loop)
        runner.start()
        def stop(signum, frame): shutdown()
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        try: server.serve_forever()
        finally:
            worker.stop.set()
            runner.join()
            worker.close()
            Path(path).unlink(missing_ok=True)
    if worker.failed:
        sys.exit(1)     # Restart=on-failure brings the service back


if __name__ == '__main__':
    main()
