"""What a Python application may look like (docs/python-apps.md).

Pure checks and texts shared by the API (node_api.py) and the root helper
(ops/cloudpanel-node), which runs Node.js and Python sites the same way. The
functions that read a project (``describe``, ``modules``) are called with the
site's own rights. Messages are shown to the user as they are.
"""
from __future__ import annotations

import os
import re
import shlex
import stat

from node_rules import MAX_COMMAND, NodeError, check_folder, clean_command  # noqa: F401

ROOT = '/opt/katman-python'                     # <3.14.11>/ and the link <3.14> to it
RELEASE_URL = 'https://raw.githubusercontent.com/astral-sh/python-build-standalone/latest-release/latest-release.json'
KINDS = ('wsgi', 'asgi', 'file', 'command')
SERVERS = {'wsgi': 'gunicorn', 'asgi': 'uvicorn'}
VENV = 'venv'                                   # in the project folder, next to the code
OLDEST = 10

VERSION_RE = re.compile(r'\A3\.(\d{1,2})\Z')
FULL_RE = re.compile(r'\A3\.(\d{1,2})\.(\d{1,3})\Z')
TARGET_RE = re.compile(r'\A[A-Za-z_]\w{0,60}(?:\.[A-Za-z_]\w{0,60}){0,6}:[A-Za-z_]\w{0,60}(?:\(\))?\Z', re.A)
FILE_RE = re.compile(r'\A(?!.*\.\.)[A-Za-z0-9_][A-Za-z0-9_./-]{0,190}\.py\Z')
PACKAGE_RE = re.compile(r'\A([A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?)(\[[A-Za-z0-9][A-Za-z0-9,._-]{0,100}\])?'
                        r'(?:\s*((?:==|~=|>=|<=|<|>)[A-Za-z0-9][A-Za-z0-9.*+!_-]{0,60}))?\Z')
PUBLIC_RE = re.compile(r'\A(?:/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}){1,4}\Z')
ASSET_RE = re.compile(r'\A([0-9a-f]{64})  (cpython-(3\.(\d{1,2})\.(\d{1,3}))\+\d{8}-(\w+)-unknown-linux-gnu-install_only_stripped\.tar\.gz)\Z')
SKIP = {'venv', 'env', 'node_modules', 'site-packages', '__pycache__', 'static', 'staticfiles', 'media', 'templates', 'migrations', 'tests'}

STARTER = '''# Projenizi bu klasöre yükleyin, sonra panelde Python sayfasından paketleri
# kurup uygulamayı yeniden başlatın. Bu dosya ve welcome.html silinebilir.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(Path(__file__).with_name("welcome.html").read_bytes())


HTTPServer(("127.0.0.1", int(os.environ["PORT"])), Page).serve_forever()
'''


# -- versions ---------------------------------------------------------------

def order(version):
    return int(VERSION_RE.match(version)[1])


def check_version(version):
    found = isinstance(version, str) and VERSION_RE.match(version)
    if not found or int(found[1]) < OLDEST:
        raise NodeError('Python sürümü geçersiz')
    return version


def installed(root=ROOT):
    """{'3.14': [(3, 14, 11), newest first]}"""
    out = {}
    try:
        names = os.listdir(root)
    except OSError:
        return out
    for name in names:
        found = FULL_RE.match(name)
        if found and os.path.isfile('%s/%s/bin/python3' % (root, name)):
            out.setdefault('3.' + found[1], []).append((3, int(found[1]), int(found[2])))
    return {version: sorted(items, reverse=True) for version, items in out.items()}


def parse_assets(text, machine):
    """[{major, version, sha256, file}] of SHA256SUMS, final releases only."""
    out = []
    for line in text.splitlines():
        found = ASSET_RE.match(line.strip())
        if found and found[6] == machine and int(found[4]) >= OLDEST:
            out.append({'major': '3.' + found[4], 'version': found[3], 'sha256': found[1], 'file': found[2], 'lts': None})
    return sorted(out, key=lambda item: -order(item['major']))


def default_version(have, offered):
    """The newest installed one, but not the release of this autumn when an
    older one is there: many packages have no ready-made build for it yet."""
    have = sorted(have, key=order, reverse=True)
    if len(have) > 1 and offered and have[0] == offered[0]:
        return have[1]
    return have[0] if have else (offered[1] if len(offered) > 1 else offered[0] if offered else None)


def support_ends(version):
    """Last month of security updates (PEP 602: five years, in October)."""
    return '%d-10-31' % (2016 + order(version))


def install_line(url, item):
    """Shell line for the locked user that owns the versions, in ROOT."""
    new = '.new-' + item['version']
    return ('set -e; rm -rf -- %(new)s; mkdir %(new)s; curl -fsSL --max-time 300 -o /tmp/python.tar.gz %(url)s;'
            ' echo "%(sha)s  /tmp/python.tar.gz" | sha256sum -c --quiet; tar -xzf /tmp/python.tar.gz -C %(new)s --strip-components=1;'
            ' %(new)s/bin/python3 -c "import ssl, sqlite3, venv"; rm -rf -- %(to)s; mv %(new)s %(to)s; ln -sfn %(to)s %(major)s'
            % {'new': new, 'url': shlex.quote(url), 'sha': item['sha256'], 'to': item['version'], 'major': item['major']})


# -- settings ---------------------------------------------------------------

def check_start(kind, value, _instances=1):
    value = str(value or '').strip()
    if kind in SERVERS:
        if not TARGET_RE.match(value):
            raise NodeError('Uygulama modül:değişken biçiminde olmalı. Örnek: app:app ya da proje.wsgi:application')
    elif kind == 'file':
        if not FILE_RE.match(value) or '//' in value:
            raise NodeError('Başlangıç dosyası app.py ya da src/main.py gibi olmalı')
    elif kind == 'command':
        value = clean_command(value)
    else:
        raise NodeError('Başlatma şekli geçersiz')
    return value


def check_public(value):
    """A folder nginx itself serves; never the project or a hidden folder."""
    value = str(value or '')
    if value and not PUBLIC_RE.match(value):
        raise NodeError('Klasör /staticfiles gibi olmalı; projenin kendisi ya da noktayla başlayan klasör açılamaz')
    return value


def parse_package(text):
    """(name, extras, version part) of ``flask``, ``uvicorn[standard]==0.40``."""
    found = PACKAGE_RE.match(str(text or '').strip())
    if not found:
        raise NodeError('Paket adı geçersiz. Örnek: flask ya da flask==3.1')
    return found[1], found[2] or '', found[3] or ''


def start_line(kind, value, workers):
    """The start command as one shell line; PORT is in the environment."""
    if kind == 'file':
        return 'exec python ./' + value
    if kind == 'command':
        return value
    if kind == 'wsgi':
        return ("exec python -m gunicorn --bind 127.0.0.1:$PORT --workers %d --threads 4 --timeout 120 --graceful-timeout 7"
                " --access-logfile - --error-logfile - '%s'" % (workers, value))
    return ("exec python -m uvicorn --host 127.0.0.1 --port $PORT --workers %d --proxy-headers --forwarded-allow-ips 127.0.0.1%s '%s'"
            % (workers, ' --factory' if value.endswith('()') else '', value.removesuffix('()')))


# Keeps requirements.txt in step with what the panel installs. Reads the file
# the way pip does (Windows PowerShell writes it as UTF-16).
REQUIREMENTS = r'''
import codecs, os, re, sys
from importlib import metadata
action, name, line = sys.argv[1:]
path = "requirements.txt"
raw = open(path, "rb").read() if os.path.exists(path) else b""
wide = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
rows = raw.decode("utf-16" if wide else "utf-8-sig").splitlines()
norm = lambda text: re.sub(r"[-_.]+", "-", text).lower()
def own(row):
    found = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", row)
    return bool(found) and norm(found[1]) == norm(name)
old = next((row for row in rows if own(row)), None)
if action == "remove":
    new = [row for row in rows if not own(row)]
elif action == "update" and old is not None:
    version = metadata.version(name)
    new = [re.sub(r"==\s*[^\s;,#]+", "==" + version, row, count=1) if own(row) else row for row in rows]
elif action == "add" and old is not None and line == name:
    new = rows
else:
    new = [row for row in rows if not own(row)] + [line]
if new != rows:
    with open(path + ".new", "w", encoding="utf-8") as out:
        out.write("".join(row + "\n" for row in new))
    os.replace(path + ".new", path)
'''
PYPROJECT = ('import tomllib;print("\\n".join(tomllib.load(open("pyproject.toml","rb")).get("project",{}).get("dependencies",[])))')


def requirements_line(action, name, line=''):
    return 'python -c %s %s %s %s' % (shlex.quote(REQUIREMENTS), action, shlex.quote(name), shlex.quote(line or name))


def venv_line(version):
    """A venv of this version; one that came with an upload does not run here."""
    base = '%s/%s/bin/python3' % (ROOT, check_version(version))
    return ('{ %(v)s/bin/python -c "import sys, pip; sys.exit(sys.version_info[:2] != (3, %(n)d) or sys.prefix == sys.base_prefix)" 2>/dev/null'
            ' || { rm -rf -- %(v)s && %(base)s -m venv %(v)s; }; }' % {'v': VENV, 'n': order(version), 'base': base})


def shell_action(version, action, value='', info=None, kind='wsgi'):
    """(shell line, text for the panel) of one job in the project folder.

    ``info`` is what ``describe`` found. Values were checked against a pattern
    without shell characters; only ``command`` is the owner's own text.
    """
    info = info or {}
    ready = venv_line(version)
    if action in ('install', 'deploy'):
        steps, text = [ready], []
        if info.get('requirements'):
            steps.append('python -m pip install -r requirements.txt')
            text.append('pip install -r requirements.txt')
        elif info.get('pyproject'):
            steps.append("python -c %s > /tmp/requirements.txt && python -m pip install -r /tmp/requirements.txt" % shlex.quote(PYPROJECT))
            text.append('pip install (pyproject.toml)')
        server = SERVERS.get(kind)
        if server:
            steps.append('{ python -c "import %s" 2>/dev/null || python -m pip install "%s"; }'
                         % (server, 'uvicorn[standard]' if server == 'uvicorn' else server))
            if not text:
                text.append('pip install ' + server)
        if action == 'deploy' and info.get('collectstatic'):
            steps.append('python manage.py collectstatic --noinput')
            text.append('manage.py collectstatic')
        return ' && '.join(steps), ' && '.join(text) or 'python -m venv venv'
    if action == 'script':
        if value not in SCRIPTS:
            raise NodeError('Komut geçersiz')
        return 'python manage.py ' + SCRIPTS[value], 'python manage.py ' + SCRIPTS[value]
    if action in ('add', 'update', 'remove'):
        name, extras, wanted = parse_package(value)
        if action == 'remove':
            return ('python -m pip uninstall -y %s && %s' % (name, requirements_line('remove', name)), 'pip uninstall ' + name)
        what = name + extras + (wanted if action == 'add' else '')
        flag = '--upgrade ' if action == 'update' else ''
        # Only a name was typed: an entry that is there already stays as it is.
        return ("%s && python -m pip install %s'%s' && %s" % (ready, flag, what, requirements_line(action, name, what)),
                'pip install ' + flag + what)
    if action == 'command':
        line = clean_command(value)
        return line, line
    raise NodeError('İşlem geçersiz')


def hint(log):
    """Ready-made package to use when one could not be compiled here."""
    if re.search(r'pg_config|psycopg2(?!-binary)', log):
        return 'psycopg2-binary'
    if re.search(r'mysql_config|mysqlclient|MYSQLCLIENT', log):
        return 'PyMySQL'
    return None


# manage.py commands offered as buttons.
SCRIPTS = {'migrate': 'migrate --noinput', 'collectstatic': 'collectstatic --noinput', 'check': 'check --deploy'}


# -- reading a project (with the site's rights) -----------------------------

def read_text(path, limit=200_000):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return ''
            raw = handle.read(limit)
    except OSError:
        return ''
    return raw.decode('utf-16' if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf-8-sig', 'replace')


def normal(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def requirement_rows(folder):
    """[(normal name, line)] of requirements.txt or pyproject.toml."""
    text = read_text(folder + '/requirements.txt')
    rows = text.splitlines()
    if not text:
        try:
            import tomllib
            found = tomllib.loads(read_text(folder + '/pyproject.toml')).get('project', {}).get('dependencies', [])
            rows = [row for row in found if isinstance(row, str)]
        except (ValueError, AttributeError, TypeError, RecursionError):
            rows = []
    out = []
    for row in rows[:1000]:
        found = re.match(r'\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(.*)', row.split(' #')[0])
        if found:
            out.append((normal(found[1]), found[2].split(';')[0].strip()[:60]))
    return out


APP_RE = re.compile(r'^(\w{1,60})\s*(?::[^=\n]{1,80})?=\s*(?:\w+\.)?(Flask|FastAPI|Starlette|Quart|Litestar|Bottle|Falcon)\(', re.M)
FACTORY_RE = re.compile(r'^def (create_app|make_app|create_application)\(', re.M)
WSGI_RE = re.compile(r'^application\s*=', re.M)
SETTINGS_RE = re.compile(r'''DJANGO_SETTINGS_MODULE['"]\s*,\s*['"]([A-Za-z_][\w.]{0,120})['"]''')
ASYNC = ('FastAPI', 'Starlette', 'Quart', 'Litestar')
NAMES = ('main.py', 'app.py', 'wsgi.py', 'asgi.py', 'application.py', 'server.py', 'run.py', 'index.py', '__init__.py')


def app_in(path, module):
    """('wsgi'|'asgi', 'module:name') of a file that makes an application."""
    text = read_text(path)
    found = APP_RE.search(text)
    if found:
        return ('asgi' if found[2] in ASYNC else 'wsgi', '%s:%s' % (module, found[1]))
    found = FACTORY_RE.search(text)
    if found:
        return ('asgi' if any(name in text for name in ASYNC) else 'wsgi', '%s:%s()' % (module, found[1]))
    if WSGI_RE.search(text):
        return ('asgi' if module.endswith('asgi') else 'wsgi', module + ':application')
    return None


def suggest(folder, names, uses):
    """How this project starts: (kind, value), or None."""
    if 'manage.py' in names:
        found = SETTINGS_RE.search(read_text(folder + '/manage.py'))
        package = found[1].split('.settings')[0] if found else None
        if package and TARGET_RE.match(package + '.wsgi:application'):
            path = folder + '/' + package.replace('.', '/')
            if 'channels' in uses and os.path.isfile(path + '/asgi.py'):
                return ('asgi', package + '.asgi:application')
            if os.path.isfile(path + '/wsgi.py'):
                return ('wsgi', package + '.wsgi:application')
    order_ = [name for name in NAMES if name in names and name != '__init__.py']
    for name in order_ + sorted(name for name in names if name.endswith('.py') and name not in order_)[:20]:
        module = name[:-3]
        found = re.fullmatch(r'[A-Za-z_]\w{0,60}', module, re.A) and app_in(folder + '/' + name, module)
        if found:
            return found
    for part in sorted(names)[:200]:
        if part in SKIP or not re.fullmatch(r'[A-Za-z_]\w{0,60}', part, re.A) or not os.path.isdir(folder + '/' + part):
            continue
        for name in NAMES:
            found = app_in('%s/%s/%s' % (folder, part, name), part if name == '__init__.py' else part + '.' + name[:-3])
            if found:
                return found
    for name in order_:
        if re.search(r'__main__|serve_forever|run_until_complete|asyncio\.run', read_text(folder + '/' + name)):
            return ('file', name)
    return None


def django_folders(folder, names):
    """{'STATIC_ROOT': '/staticfiles', 'MEDIA_ROOT': '/media'} of the settings
    file; '' for one that is set in a way this cannot read."""
    if 'manage.py' not in names:
        return {}
    found = SETTINGS_RE.search(read_text(folder + '/manage.py'))
    base = folder + '/' + (found[1] if found else 'settings').replace('.', '/')
    paths = [base + '.py', os.path.dirname(base) + '/base.py', os.path.dirname(base) + '/common.py', base + '/__init__.py', base + '/base.py']
    out = {}
    for path in paths:
        for key, value in re.findall(r'(?m)^[ \t]*(STATIC_ROOT|MEDIA_ROOT)[ \t]*=(.*)$', read_text(path)):
            value = value.split('#')[0]
            parts = [] if re.search(r'env|config|get', value, re.I) else re.findall(r"""['"]([^'"]*)['"]""", value)
            place = '' if not parts or parts[0].startswith('/') else '/' + '/'.join(part.strip('/') for part in parts)
            out[key] = place if PUBLIC_RE.match(place) else ''
    return out


def describe(base, relative):
    """What the panel needs to know about one folder with Python code."""
    folder = base + relative
    try:
        names = sorted(os.listdir(folder))[:2000]
    except OSError:
        return None
    files = [name for name in names if FILE_RE.match(name) and name not in ('manage.py', 'setup.py', 'conftest.py')]
    rows = requirement_rows(folder)
    has = 'requirements.txt' in names
    project = 'pyproject.toml' in names
    if not (files or has or project or 'manage.py' in names):
        return None
    uses = [name for name in ('django', 'flask', 'fastapi', 'channels', 'celery') if name in {row[0] for row in rows}]
    start, public = suggest(folder, names, uses), django_folders(folder, names)
    return {'path': relative, 'name': '', 'files': files[:40], 'requirements': has, 'pyproject': project and not has,
            'needs': len(rows), 'uses': uses, 'start': list(start) if start else None, 'django': 'manage.py' in names,
            'scripts': [[key, 'python manage.py ' + line] for key, line in SCRIPTS.items()] if 'manage.py' in names else [],
            'locks': [], 'collectstatic': 'STATIC_ROOT' in public, 'static': public.get('STATIC_ROOT', ''), 'media': public.get('MEDIA_ROOT', ''),
            'installed': os.path.isfile('%s/%s/bin/python' % (folder, VENV))}


def modules(folder):
    """Installed packages, the wanted ones first; None without a project."""
    if describe(folder, '') is None:
        return None
    wanted, out = dict(requirement_rows(folder)), {}
    lib = '%s/%s/lib' % (folder, VENV)
    try:
        places = ['%s/%s/site-packages' % (lib, name) for name in os.listdir(lib) if name.startswith('python3.')]
        entries = [(place, name) for place in places for name in os.listdir(place) if name.endswith('.dist-info')]
    except OSError:
        entries = []
    for place, name in entries[:800]:
        head = read_text('%s/%s/METADATA' % (place, name), 20_000).split('\n\n', 1)[0]
        info = dict(re.findall(r'(?m)^(Name|Version|Summary): (.{1,300})', head))
        key = normal(info.get('Name') or name.split('-')[0])
        out[key] = {'name': str(info.get('Name') or key)[:100], 'version': info.get('Version', '')[:40] or None,
                    'about': info.get('Summary', '')[:200], 'wanted': wanted.get(key), 'dev': False}
    for key, spec in wanted.items():
        out.setdefault(key, {'name': key[:100], 'version': None, 'about': '', 'wanted': spec, 'dev': False})
    return sorted(out.values(), key=lambda item: (item['wanted'] is None, item['name'].lower()))


# -- nginx ------------------------------------------------------------------

STATIC_RE = re.compile(r'(?ms)^[ \t]*# BEGIN KATMAN APP FILES[^\n]*\n.*?^[ \t]*# END KATMAN APP FILES[ \t]*\n')


def static_block(folder, static_dir, media_dir):
    """/static/ and /media/ served by nginx: Django does not do it itself. A
    link in there leads nowhere its owner could not go."""
    out = ''
    for url, path, age in (('/static/', check_public(static_dir), '7d'), ('/media/', check_public(media_dir), '1h')):
        if path:
            out += ('  location ^~ %s {\n    alias %s%s/;\n    disable_symlinks if_not_owner from=%s;\n    expires %s;\n'
                    '    access_log off;\n    add_header X-Content-Type-Options nosniff always;\n    location ~ /\\. { deny all; }\n  }\n' % (url, folder, path, folder, age))
    return '  # BEGIN KATMAN APP FILES (managed; do not edit)\n%s  # END KATMAN APP FILES\n' % out if out else ''
