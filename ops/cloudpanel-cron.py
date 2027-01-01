#!/usr/bin/python3 -I
"""Scheduled tasks for panel sites (Plesk "Zamanlanmış Görevler"), root helper.

Verbs (exact argv):
    sync           rewrite /etc/cron.d/katman-cron from site_cron_jobs
    run <job-uuid> run one job now (cron calls this; the API may too)

Containment (security goal: a hacked site stays inside itself):
* The crontab line carries only the job UUID. The command text never reaches
  a shell on the host.
* kind=url (PHP sites): GET https://<own host><path> through 127.0.0.1:443
  (SNI + Host, no DNS), so the request runs under the site's hardened PHP-FPM
  pool exactly like a visitor request. The host must still be one of the
  site's own, non-deleted domains.
* kind=command (container sites): `docker exec --user <image user>` inside the
  site's own container. Refused when the container user is root/empty, when the
  site is asleep (never woken by cron) or the container is not running.
* A suspended subscription runs nothing: its jobs leave the crontab at the next
  sync (the API syncs on every suspend/resume) and `run` skips them.
* One run per job at a time (flock), hard timeouts, last 4 KB of output kept.
  Results are written through psql with the values on stdin (never argv).
"""
import base64
import fcntl
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from uuid import UUID

CRON_FILE = Path('/etc/cron.d/katman-cron')
LOCK_DIR = Path('/run/katman-cron')
RUNUSER = '/usr/sbin/runuser'
PSQL = '/usr/bin/psql'
NODE_HELPER = '/usr/local/sbin/cloudpanel-node'
PG_DATABASE = 'cloudpanel_control'
URL_TIMEOUT = 300
COMMAND_TIMEOUT = 3600
OUTPUT_MAX = 4096
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
HOST_RE = re.compile(r'\A(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')
PATH_RE = re.compile(r'\A/[A-Za-z0-9/_.~\-?=&+:,%]{0,499}\Z')
PHP_PATH_RE = re.compile(r'\A(?!.*(?:^|/)\.\.(?:/|$))[A-Za-z0-9_][A-Za-z0-9_./-]{0,299}\.php\Z')
PHP_VERSION_RE = re.compile(r'\A8\.[0-9]\Z')
ADMIN_RE = re.compile(r'^php_admin_(value|flag)\[([a-z0-9_.]{1,64})\]\s*=\s*(.*?)\s*$')
SYSTEMD_RUN = '/usr/bin/systemd-run'
PHP_ROOT = '/etc/php'
PHP_TIMEOUT = 300
FIELD_RE = re.compile(r'\A(?:\*|\d{1,2}(?:-\d{1,2})?)(?:/\d{1,2})?(?:,(?:\*|\d{1,2}(?:-\d{1,2})?)(?:/\d{1,2})?)*\Z')
RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
MACROS = ('@hourly', '@daily', '@weekly', '@monthly')


class Failure(Exception):
    pass


def valid_schedule(text):
    text = (text or '').strip()
    if text in MACROS:
        return True
    fields = text.split()
    if len(fields) != 5:
        return False
    for field, (low, high) in zip(fields, RANGES):
        if not FIELD_RE.match(field):
            return False
        for part in field.split(','):
            base, _, step = part.partition('/')
            if step and not 1 <= int(step) <= high:
                return False
            if base != '*':
                bounds = [int(n) for n in base.split('-')]
                if any(not low <= n <= high for n in bounds) or (len(bounds) == 2 and bounds[0] > bounds[1]):
                    return False
    return True


def psql(script, timeout=30):
    out = subprocess.run([RUNUSER, '-u', 'postgres', '--', PSQL, '--no-psqlrc', '--quiet',
                          '--no-align', '--tuples-only', '--set=ON_ERROR_STOP=1',
                          '--dbname=' + PG_DATABASE, '--file=-'],
                         input=script.encode(), capture_output=True, timeout=timeout,
                         check=False, cwd='/', env=ENV)
    if out.returncode != 0:
        raise Failure('database failed')
    return out.stdout.decode()


def b64_literal(value):
    return "convert_from(decode('%s','base64'),'UTF8')" % base64.b64encode(
        value.encode('utf-8', 'replace')).decode('ascii')


def sync():
    # Read and replace under one lock: an older snapshot written last would drop
    # the jobs of a subscription that was resumed in between.
    LOCK_DIR.mkdir(mode=0o700, exist_ok=True)
    with open(LOCK_DIR / 'sync.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return write_crontab()


def write_crontab():
    rows = json.loads(psql(
        "SELECT coalesce(json_agg(json_build_object('id',j.id,'schedule',j.schedule) ORDER BY j.id),'[]')"
        " FROM site_cron_jobs j JOIN sites s ON s.id=j.site_id"
        " WHERE j.enabled AND s.state NOT IN ('deleting','failed')"
        " AND NOT EXISTS (SELECT 1 FROM subscriptions b"
        " WHERE b.id=s.subscription_id AND b.status='suspended');\n").strip() or '[]')
    lines = ['# Managed by cloudpanel-cron; do not edit. One line per panel job id.',
             'SHELL=/bin/sh', 'PATH=/usr/sbin:/usr/bin:/sbin:/bin', 'MAILTO=""']
    for row in rows:
        job = str(UUID(str(row['id'])))
        if valid_schedule(row['schedule']):
            lines.append('%s root /usr/local/sbin/cloudpanel-cron run %s >/dev/null 2>&1'
                         % (row['schedule'].strip(), job))
    text = '\n'.join(lines) + '\n'
    if CRON_FILE.exists() and CRON_FILE.read_text() == text:
        return {'status': 'ok', 'changed': False, 'jobs': len(lines) - 4}
    fd, tmp = tempfile.mkstemp(dir=str(CRON_FILE.parent), prefix='.katman-cron-')
    with os.fdopen(fd, 'w') as handle:
        handle.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, CRON_FILE)
    return {'status': 'ok', 'changed': True, 'jobs': len(lines) - 4}


def load_job(job_id):
    raw = psql(
        "SELECT coalesce((SELECT json_build_object('id',j.id,'kind',j.kind,'host',j.host,"
        "'target',j.target,'enabled',j.enabled,'site_id',s.id,'site_kind',s.kind,"
        "'state',s.state,"
        "'suspended',EXISTS(SELECT 1 FROM subscriptions b"
        " WHERE b.id=s.subscription_id AND b.status='suspended'),"
        "'php_version',(SELECT p.php_version FROM site_php_settings p WHERE p.site_id=s.id),"
        "'docroot',(SELECT d.docroot FROM domains d WHERE d.site_id=s.id AND d.status='active'"
        " AND lower(d.hostname::text)=lower(coalesce(j.host,'')) LIMIT 1),"
        "'host_ok',EXISTS(SELECT 1 FROM domains d WHERE d.site_id=s.id AND d.status='active'"
        " AND d.kind<>'alias' AND lower(d.hostname::text)=lower(coalesce(j.host,''))))::text"
        " FROM site_cron_jobs j JOIN sites s ON s.id=j.site_id WHERE j.id='%s'),'null');\n"
        % job_id).strip()
    job = json.loads(raw or 'null')
    if not job:
        raise Failure('job not found')
    return job


def save(job_id, status, code, duration_ms, output):
    tail = output[-OUTPUT_MAX:] if output else ''
    psql("UPDATE site_cron_jobs SET last_run_at=now(),last_status='%s',last_exit=%s,"
         "last_duration_ms=%d,last_output=%s WHERE id='%s';\n"
         % (status, 'NULL' if code is None else int(code), int(duration_ms),
            b64_literal(tail), job_id))


def fetch(host, path):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    deadline = time.monotonic() + URL_TIMEOUT
    with socket.create_connection(('127.0.0.1', 443), timeout=30) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(('GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: KatmanPanel-Cron/1.0\r\n'
                         'Accept-Encoding: identity\r\nConnection: close\r\n\r\n'
                         % (path, host)).encode('ascii'))
            data = b''
            while len(data) < 65536 and time.monotonic() < deadline:
                tls.settimeout(max(1, deadline - time.monotonic()))
                chunk = tls.recv(16384)
                if not chunk:
                    break
                data += chunk
    head = data.split(b'\r\n', 1)[0].decode('latin-1', 'replace')
    parts = head.split(' ', 2)
    code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    body = data.partition(b'\r\n\r\n')[2][:OUTPUT_MAX].decode('utf-8', 'replace')
    return code, head + '\n' + body


def pool_settings(version, user):
    """php_admin_* lines of the FPM pool that runs as ``user`` (exact match)."""
    pool_dir = Path(PHP_ROOT) / version / 'fpm' / 'pool.d'
    for conf in sorted(pool_dir.glob('*.conf')):
        try:
            text = conf.read_text()
        except OSError:
            continue
        if not re.search(r'^user\s*=\s*%s\s*$' % re.escape(user), text, re.M):
            continue
        values = []
        for line in text.splitlines():
            match = ADMIN_RE.match(line.strip())
            if match and '\n' not in match.group(3):
                values.append((match.group(2), match.group(3)))
        return values
    raise Failure('PHP-FPM pool for the site was not found')


def run_php(job):
    user = 'ks' + UUID(job['site_id']).hex[:18]
    version = job.get('php_version') or '8.3'
    if not PHP_VERSION_RE.match(version):
        raise Failure('unsupported PHP version')
    binary = '/usr/bin/php' + version
    docroot = job.get('docroot') or ''
    home_htdocs = '/home/%s/htdocs/' % user
    if not docroot.startswith(home_htdocs) or not PHP_PATH_RE.match(job['target']):
        raise Failure('script path is not allowed')
    root = os.path.realpath(docroot)
    script = os.path.realpath(os.path.join(root, job['target']))
    if not script.startswith(root + '/') or not os.path.isfile(script):
        raise Failure('script not found inside the docroot')
    settings = pool_settings(version, user)
    if not any(key == 'open_basedir' for key, _ in settings):
        raise Failure('pool has no open_basedir; refusing to run')
    args = [SYSTEMD_RUN, '--quiet', '--wait', '--pipe', '--collect',
            '-p', 'User=' + user, '-p', 'Group=' + user,
            '-p', 'MemoryMax=512M', '-p', 'CPUQuota=50%', '-p', 'TasksMax=32',
            '-p', 'RuntimeMaxSec=%d' % PHP_TIMEOUT, '-p', 'NoNewPrivileges=yes',
            '-p', 'PrivateTmp=yes', '-p', 'WorkingDirectory=' + os.path.dirname(script),
            '--', binary]
    for key, value in settings:
        if key == 'max_execution_time':
            continue
        args += ['-d', '%s=%s' % (key, value)]
    args += ['-d', 'max_execution_time=%d' % PHP_TIMEOUT, script]
    out = subprocess.run(args, capture_output=True, timeout=PHP_TIMEOUT + 30, check=False, env=ENV)
    output = (out.stdout + out.stderr)[-OUTPUT_MAX:].decode('utf-8', 'replace')
    return out.returncode, output


def run(job_id):
    job_id = str(UUID(job_id))
    LOCK_DIR.mkdir(mode=0o700, exist_ok=True)
    lock = open(LOCK_DIR / (job_id + '.lock'), 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return {'status': 'skipped', 'reason': 'already running'}
    job = load_job(job_id)
    started = time.monotonic()
    status, code, output = 'failed', None, ''
    try:
        if not job['enabled'] or job['state'] != 'ready':
            status, output = 'skipped', 'job disabled or site not ready'
        elif job['suspended']:
            status, output = 'skipped', 'subscription is suspended'
        elif job['kind'] == 'url':
            host = (job['host'] or '').lower()
            if not (HOST_RE.match(host) and job['host_ok'] and PATH_RE.match(job['target'])):
                raise Failure('host or path is not allowed')
            code, output = fetch(host, job['target'])
            status = 'ok' if 200 <= code < 400 else 'failed'
        elif job['kind'] == 'php':
            if job['site_kind'] != 'php' or not job['host_ok']:
                raise Failure('PHP scripts run only on the site\'s own PHP domain')
            try:
                code, output = run_php(job)
                status = 'ok' if code == 0 else 'failed'
            except subprocess.TimeoutExpired:
                status, output = 'timeout', 'timed out after %d s' % PHP_TIMEOUT
        elif job['kind'] == 'command':
            if job['site_kind'] not in ('node', 'python', 'dotnet'):
                raise Failure('commands run only in application sites')
            done = subprocess.run([NODE_HELPER, 'cron', job['site_id']], input=job['target'].encode(),
                                  capture_output=True, timeout=COMMAND_TIMEOUT + 90, check=False, env=ENV)
            answer = json.loads(done.stdout or b'{}')
            if answer.get('status') != 'ok':
                raise Failure(answer.get('message') or 'command could not start')
            code, output = answer['exit'], answer['output'][-OUTPUT_MAX:]
            status = 'ok' if code == 0 else 'failed'
        else:
            raise Failure('unknown kind')
    except socket.timeout:
        status, output = 'timeout', 'timed out'
    except Exception as exc:  # noqa: BLE001 - recorded, never raised to cron
        status, output = 'failed', str(exc)[:300]
    save(job_id, status, code, (time.monotonic() - started) * 1000, output)
    return {'status': status, 'exit': code}


def main(argv):
    if os.geteuid() != 0:
        print(json.dumps({'status': 'error', 'error': 'root required'}))
        return 2
    try:
        if argv == ['sync']:
            result = sync()
        elif len(argv) == 2 and argv[0] == 'run':
            result = run(argv[1])
        else:
            print(json.dumps({'status': 'error', 'error': 'usage: sync | run <uuid>'}))
            return 2
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({'status': 'error', 'error': str(exc)[:200]}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
