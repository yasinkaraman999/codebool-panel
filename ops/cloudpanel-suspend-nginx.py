#!/usr/bin/python3 -I
"""Enforce subscription/domain suspension in nginx (root helper).

`apply` makes nginx answer every suspended hostname with a 503 page:

1. `/etc/nginx/katman-suspend/hosts.map`  one `<hostname> 1;` line per domain
   whose status is `suspended` (read from the control database; names are
   re-validated, anything odd is dropped).
2. `/etc/nginx/sites-enabled/000-katman-suspend.conf`  the http-level
       map $host $katman_suspended { default 0; include .../hosts.map; }
   (CloudPanel's nginx.conf includes only sites-enabled/*.conf in `http`).
3. one marker block in `/etc/nginx/global_settings`, which CloudPanel includes
   at server level in the serving block of every site vhost:
       if ($katman_suspended) { rewrite ^ /__katman_suspended last; }
       location = /__katman_suspended { internal; ... include <page>; }

Every write is rolled back if `nginx -t` fails; nginx is reloaded only on a
change. Idempotent: re-running (also after CloudPanel rewrites
global_settings) leaves exactly one block. The panel host is never listed.

Usage: cloudpanel-suspend-nginx apply
"""
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path('/etc/nginx')
MAP_DIR = ROOT / 'katman-suspend'
MAP_FILE = MAP_DIR / 'hosts.map'
HTTP_CONF = ROOT / 'sites-enabled' / '000-katman-suspend.conf'
GLOBAL = ROOT / 'global_settings'
NGINX = '/usr/sbin/nginx'
SYSTEMCTL = '/usr/bin/systemctl'
RUNUSER = '/usr/sbin/runuser'
PSQL = '/usr/bin/psql'
PG_DATABASE = 'cloudpanel_control'
HOST_RE = re.compile(r'\A(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')
BEGIN = '# BEGIN KATMAN SUSPEND (managed; do not edit)'
END = '# END KATMAN SUSPEND'
PAGE = '/etc/nginx/katman-pages/suspended.conf'      # site_pages.py
# ACME HTTP-01 stays reachable on a suspended host so certificates keep
# renewing; everything else gets the suspension page.
HTTP_TEXT = ('# Managed by cloudpanel-suspend-nginx; do not edit.\n'
             'map $host $katman_suspended_host {\n    default 0;\n    include %s;\n}\n'
             'map $uri $katman_acme {\n    default 0;\n    ~^/\\.well-known/acme-challenge/ 1;\n}\n'
             'map "$katman_suspended_host:$katman_acme" $katman_suspended {\n'
             '    default 0;\n    "1:0" 1;\n}\n' % MAP_FILE)
BLOCK = ('%s\nif ($katman_suspended) { rewrite ^ /__katman_suspended last; }\n'
         'location = /__katman_suspended {\n    internal;\n'
         '    add_header Cache-Control "no-store" always;\n    add_header Retry-After 3600 always;\n'
         "    include %s;\n}\n%s\n" % (BEGIN, PAGE, END))
BLOCK_RE = re.compile(re.escape(BEGIN) + r'.*?' + re.escape(END) + r'\n?', re.S)


class Failure(Exception):
    pass


def suspended_hosts():
    query = ("SELECT coalesce(json_agg(DISTINCT lower(hostname::text)),'[]'::json)"
             " FROM domains WHERE status='suspended'")
    out = subprocess.run([RUNUSER, '-u', 'postgres', '--', PSQL, '--no-psqlrc', '--quiet',
                          '--no-align', '--tuples-only', '--dbname=' + PG_DATABASE, '-c', query],
                         capture_output=True, timeout=30, check=False, cwd='/',
                         env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    if out.returncode != 0:
        raise Failure('database read failed')
    hosts = json.loads(out.stdout.decode() or '[]')
    panel = os.environ.get('KATMAN_PANEL_HOST', '').lower()
    return sorted(h for h in hosts if isinstance(h, str) and HOST_RE.match(h) and h != panel)


def map_text(hosts):
    return '# Managed by cloudpanel-suspend-nginx; do not edit.\n' + ''.join(
        '%s 1;\n' % h for h in hosts)


def with_block(text):
    stripped = BLOCK_RE.sub('', text)
    if BEGIN in stripped or END in stripped:
        raise Failure('unbalanced suspend marker in global_settings')
    if not stripped.endswith('\n'):
        stripped += '\n'
    return stripped + BLOCK


def write_atomic(path, text, mode=0o644):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix='.katman-suspend-')
    with os.fdopen(fd, 'w') as handle:
        handle.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def apply():
    if os.geteuid() != 0:
        raise Failure('root required')
    if not GLOBAL.is_file() or GLOBAL.is_symlink():
        raise Failure('global_settings missing')
    hosts = suspended_hosts()
    targets = {MAP_FILE: map_text(hosts), HTTP_CONF: HTTP_TEXT,
               GLOBAL: with_block(GLOBAL.read_text())}
    previous = {p: (p.read_text() if p.exists() else None) for p in targets}
    changed = [p for p, text in targets.items() if previous[p] != text]
    if not changed:
        return {'status': 'ok', 'changed': False, 'suspended': len(hosts)}
    try:
        for path in changed:
            write_atomic(path, targets[path])
        test = subprocess.run([NGINX, '-t'], capture_output=True, timeout=60, check=False)
        if test.returncode != 0:
            raise Failure('nginx -t rejected the change')
    except Exception:
        for path in changed:
            if previous[path] is None:
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
            else:
                write_atomic(path, previous[path])
        raise
    subprocess.run([SYSTEMCTL, 'reload', 'nginx'], capture_output=True, timeout=60, check=True)
    return {'status': 'ok', 'changed': True, 'suspended': len(hosts)}


def main(argv):
    if argv != ['apply']:
        print(json.dumps({'status': 'error', 'error': 'usage: apply'}))
        return 2
    try:
        print(json.dumps(apply()))
        return 0
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({'status': 'error', 'error': str(exc)[:200]}))
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
