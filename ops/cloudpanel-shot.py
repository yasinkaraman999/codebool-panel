#!/usr/bin/python3 -I
"""Site preview screenshots (root helper; Chromium snap, containment first).

Verbs:
    setup              shot user, snap homedirs, JS-off policy, companions off
    shot <domain-uuid> one 640x400 PNG of https://<host>/
    all                every active, non-alias, awake domain (daily timer)

Containment (a customer page is untrusted input to a browser):
* Chromium runs as `katman-shot` (uid >= 1000, no login, locked password),
  never root, with its own sandbox on, in a transient systemd unit:
  MemoryMax 450M, RuntimeMaxSec 45, IPAddressDeny=any + allow localhost and
  this host's public IPv4 only (the page cannot reach any other host).
* JavaScript is off via the managed policy DefaultJavaScriptSetting=2
  (`--blink-settings=scriptEnabled=false` breaks headless screenshots), so a
  page cannot script requests against local services.
* Only hostnames from `domains` (active, not alias, not asleep) are shot.
* Output is validated as PNG (< 2 MB) and copied root:controlapi 0640 into
  /var/lib/cloudpanel-shots/<domain-uuid>.png. One shot at a time (flock).

Nothing of this stays running between shots: the snap's CUPS services are
stopped and disabled (printing is off by policy), the shot user does not
linger, and its user manager (runtime dir, D-Bus) is started only for the
length of one run and stopped afterwards.
"""
import contextlib
import fcntl
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from uuid import UUID

USER = 'katman-shot'
HOMEDIRS = '/mnt/katman-home'
HOME = HOMEDIRS + '/' + USER
CHROMIUM = '/snap/bin/chromium'
POLICY_DIR = Path('/var/snap/chromium/current/policies/managed')
POLICY = {'DefaultJavaScriptSetting': 2, 'DownloadRestrictions': 3, 'PrintingEnabled': False}
OUT_DIR = Path('/var/lib/cloudpanel-shots')
LOCK = '/run/katman-shot.lock'
RUNUSER = '/usr/sbin/runuser'
PSQL = '/usr/bin/psql'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin', 'LANG': 'C.UTF-8'}
HOST_RE = re.compile(r'\A(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')
MAX_PNG = 2 * 1024 * 1024


class Failure(Exception):
    pass


def run(args, timeout=120, check=True):
    out = subprocess.run(args, capture_output=True, timeout=timeout, check=False, env=ENV, cwd='/')
    if check and out.returncode != 0:
        raise Failure('%s failed' % os.path.basename(args[0]))
    return out


def psql_json(query):
    out = run([RUNUSER, '-u', 'postgres', '--', PSQL, '--no-psqlrc', '--quiet', '--no-align',
               '--tuples-only', '--dbname=cloudpanel_control', '-c', query], timeout=30)
    return json.loads(out.stdout.decode().strip() or 'null')


def public_ip():
    out = run(['/usr/sbin/ip', '-4', 'route', 'get', '1.1.1.1'], timeout=10)
    match = re.search(r'\bsrc (\d{1,3}(?:\.\d{1,3}){3})\b', out.stdout.decode())
    if not match:
        raise Failure('no public IPv4')
    return match.group(1)


def setup():
    if not os.path.exists(CHROMIUM):
        raise Failure('chromium snap is not installed (snap install chromium)')
    os.makedirs(HOMEDIRS, mode=0o755, exist_ok=True)
    current = run(['/usr/bin/snap', 'get', 'system', 'homedirs'], check=False).stdout.decode().strip()
    dirs = [d for d in current.split(',') if d]
    if HOMEDIRS not in dirs:
        run(['/usr/bin/snap', 'set', 'system', 'homedirs=' + ','.join(dirs + [HOMEDIRS])])
    try:
        pwd.getpwnam(USER)
    except KeyError:
        run(['/usr/sbin/useradd', '--create-home', '--home-dir', HOME, '--shell', '/usr/sbin/nologin', USER])
        run(['/usr/bin/passwd', '-l', USER])
    os.chmod(HOME, 0o700)
    run(['/usr/bin/loginctl', 'disable-linger', USER], check=False)
    companions_off()
    POLICY_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    target = POLICY_DIR / 'katman-shot.json'
    text = json.dumps(POLICY) + '\n'
    if not target.exists() or target.read_text() != text:
        target.write_text(text)
        os.chmod(target, 0o644)
    OUT_DIR.mkdir(mode=0o750, exist_ok=True)
    shutil.chown(OUT_DIR, 'root', 'controlapi')
    os.chmod(OUT_DIR, 0o750)
    return {'status': 'ok'}


def companions_off():
    """Chromium pulls in the cups snap; headless shots never print."""
    out = run(['/usr/bin/snap', 'services', 'cups'], check=False)
    if out.returncode == 0 and re.search(rb'\benabled\b|\bactive\b', out.stdout):
        run(['/usr/bin/snap', 'stop', '--disable', 'cups'], timeout=180)
    # The cups snap's stop hook calls a missing script (exit 127), so the
    # stopped unit is left "failed" and would raise a systemd_failure alert.
    run(['/usr/bin/systemctl', 'reset-failed', 'snap.cups.cupsd.service',
         'snap.cups.cups-browsed.service'], check=False)


@contextlib.contextmanager
def shot_session():
    """The shot user's systemd/D-Bus/runtime dir, only while shooting."""
    uid = pwd.getpwnam(USER).pw_uid
    units = ['user@%d.service' % uid, 'user-runtime-dir@%d.service' % uid]
    run(['/usr/bin/systemctl', 'start', units[0]], timeout=60)
    try:
        yield
    finally:
        run(['/usr/bin/systemctl', 'stop', *units], timeout=60, check=False)


def is_png(path):
    with open(path, 'rb') as handle:
        return handle.read(8) == b'\x89PNG\r\n\x1a\n'


def shoot(domain_id):
    domain_id = str(UUID(domain_id))
    row = psql_json(
        "SELECT coalesce((SELECT json_build_object('host',lower(d.hostname::text),'status',d.status,"
        "'kind',d.kind) FROM domains d"
        " WHERE d.id='%s'),'null')" % domain_id)
    if not row or row['status'] != 'active' or row['kind'] == 'alias':
        return {'status': 'skipped', 'reason': 'domain not active'}
    host = row['host']
    if not HOST_RE.match(host):
        raise Failure('invalid hostname')
    user = pwd.getpwnam(USER)
    common = Path(HOME) / 'snap' / 'chromium' / 'common'
    run([RUNUSER, '-u', USER, '--', '/usr/bin/mkdir', '-p', str(common)], timeout=10)
    name = 'shot-' + domain_id + '.png'
    target = common / name
    if target.exists():
        target.unlink()
    ip = public_ip()
    args = ['/usr/bin/systemd-run', '--quiet', '--wait', '--collect', '--pipe',
            '-p', 'User=' + USER, '-p', 'Group=' + USER,
            '-p', 'MemoryMax=450M', '-p', 'RuntimeMaxSec=45', '-p', 'TasksMax=128',
            # Public IP only, never loopback: a site redirecting to
            # 127.0.0.1 (metrics exporter, control API) must not be captured.
            '-p', 'IPAddressDeny=any', '-p', 'IPAddressAllow=' + ip,
            '-p', 'Nice=10', '-p', 'WorkingDirectory=' + HOME,
            '-p', 'Environment=HOME=' + HOME,
            '-p', 'Environment=XDG_RUNTIME_DIR=/run/user/%d' % user.pw_uid,
            '--', CHROMIUM, '--headless=new', '--disable-gpu', '--hide-scrollbars', '--mute-audio',
            '--no-first-run', '--disable-extensions', '--disable-background-networking',
            '--disable-sync', '--disable-quic', '--window-size=1280,800',
            '--force-device-scale-factor=0.5', '--screenshot=' + str(target),
            # Every name resolves to this host, so a redirect to another site
            # cannot leave the server either (and proxied sites still render).
            '--host-resolver-rules=MAP * ' + ip,
            'https://' + host + '/']
    run(args, timeout=60, check=False)
    if not target.exists() or target.stat().st_size > MAX_PNG or not is_png(target):
        return {'status': 'failed', 'host': host}
    OUT_DIR.mkdir(mode=0o750, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(OUT_DIR), prefix='.shot-')
    with os.fdopen(fd, 'wb') as out, open(target, 'rb') as source:
        shutil.copyfileobj(source, out)
    os.chmod(tmp, 0o640)
    shutil.chown(tmp, 'root', 'controlapi')
    os.replace(tmp, OUT_DIR / (domain_id + '.png'))
    target.unlink()
    return {'status': 'ok', 'host': host}


def shoot_all():
    ids = psql_json("SELECT coalesce(json_agg(d.id),'[]') FROM domains d"
                    " WHERE d.status='active' AND d.kind<>'alias' AND d.site_id IS NOT NULL") or []
    results = {}
    for domain_id in ids:
        try:
            results[str(domain_id)] = shoot(str(domain_id))['status']
        except Exception:  # noqa: BLE001 - one bad site never stops the batch
            results[str(domain_id)] = 'failed'
    return {'status': 'ok', 'results': results}


def main(argv):
    if os.geteuid() != 0:
        print(json.dumps({'status': 'error', 'error': 'root required'}))
        return 2
    try:
        if argv == ['setup']:
            result = setup()
        else:
            with open(LOCK, 'w') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if argv == ['all']:
                    with shot_session():
                        result = shoot_all()
                elif len(argv) == 2 and argv[0] == 'shot':
                    with shot_session():
                        result = shoot(argv[1])
                else:
                    print(json.dumps({'status': 'error', 'error': 'usage: setup | shot <uuid> | all'}))
                    return 2
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({'status': 'error', 'error': str(exc)[:200]}))
        return 1
    print(json.dumps(result))
    return 0 if result.get('status') in ('ok', 'skipped') else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
