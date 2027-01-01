"""Python sites: input rules, finding the application, packages, unit and nginx
text (python_rules.py, ops/cloudpanel-node, docs/python-apps.md)."""
import http.client
import importlib.machinery
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))

import python_rules as rules  # noqa: E402


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace('-', '_') + '_python_test', str(ROOT / 'ops' / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    return module


h = load('cloudpanel-node')
USER = 'ks11f326c0689b4654af'
SITE = {'site': '11f326c0-689b-4654-af9c-cbb19ca12f58', 'runtime': 'python', 'user': USER, 'uid': 1010, 'gid': 1010,
        'domain': 'app.test', 'project': '/home/%s/htdocs/app.test' % USER, 'state': 'ready', 'active': True, 'enabled': True,
        'major': '3.14', 'folder': '', 'kind': 'wsgi', 'value': 'app:app', 'auto': True, 'workers': 2, 'static': '', 'media': '',
        'manager': None, 'port': 3000, 'instances': 1, 'memory': 512, 'cpu': 500}


def write(folder, files):
    for name, text in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text)
    return str(folder)


# -- versions -----------------------------------------------------------------

def test_versions_come_from_the_checksum_list():
    line = '%s  cpython-%s+20261201-%s-unknown-linux-gnu-%s.tar.gz'
    text = '\n'.join([line % ('a' * 64, '3.14.11', 'x86_64', 'install_only_stripped'), line % ('b' * 64, '3.15.3', 'x86_64', 'install_only_stripped'),
                      line % ('c' * 64, '3.14.11', 'aarch64', 'install_only_stripped'), line % ('d' * 64, '3.14.11', 'x86_64', 'install_only'),
                      line % ('e' * 64, '3.16.0a3', 'x86_64', 'install_only_stripped'), line % ('f' * 64, '3.9.25', 'x86_64', 'install_only_stripped')])
    items = rules.parse_assets(text, 'x86_64')
    assert [(item['major'], item['version'], item['sha256'][0]) for item in items] == [('3.15', '3.15.3', 'b'), ('3.14', '3.14.11', 'a')]
    install = rules.install_line('https://example.test/x', items[1])
    assert '%s  /tmp/python.tar.gz' % ('a' * 64) in install and 'sha256sum -c' in install
    assert install.index('sha256sum -c') < install.index('tar -xzf') < install.index('ln -sfn 3.14.11 3.14')


def test_a_new_site_does_not_start_on_the_newest_release():
    offered = ['3.15', '3.14', '3.13']
    assert rules.default_version({}, offered) == '3.14'
    assert rules.default_version({'3.15': 1, '3.13': 1}, offered) == '3.13'
    assert rules.default_version({'3.15': 1}, offered) == '3.15'
    assert rules.default_version({'3.9': 1, '3.10': 1}, []) == '3.10'          # not by text
    for bad in ('3', '3.9', '2.7', '3.14.1', '3.x', None, 3.14, '3.14\n'):
        with pytest.raises(rules.NodeError):
            rules.check_version(bad)


# -- settings -----------------------------------------------------------------

@pytest.mark.parametrize('kind,value', [
    ('wsgi', 'app'), ('wsgi', "app:app'"), ('wsgi', 'a b:app'), ('wsgi', '../x:app'), ('asgi', 'main:app; id'), ('asgi', 'main:'),
    ('file', '../a.py'), ('file', '/etc/a.py'), ('file', 'a.sh'), ('file', '-c.py'), ('file', 'a//b.py'), ('command', ''), ('command', 'a\nb'), ('x', 'a')])
def test_bad_start_settings(kind, value):
    with pytest.raises(rules.NodeError):
        rules.check_start(kind, value)


def test_start_lines():
    assert "gunicorn --bind 127.0.0.1:$PORT --workers 3 " in rules.start_line('wsgi', 'proje.wsgi:application', 3)
    line = rules.start_line('asgi', 'app:create_app()', 1)
    assert '--factory' in line and line.endswith("'app:create_app'")
    assert '--factory' not in rules.start_line('asgi', 'main:app', 1)
    assert rules.start_line('file', 'src/bot.py', 1) == 'exec python ./src/bot.py'


@pytest.mark.parametrize('value', ['/', '/.git', '/static/../..', '/a b', 'static', '/static/', '//x', '/a\n'])
def test_nginx_never_gets_the_project_or_a_hidden_folder(value):
    with pytest.raises(rules.NodeError):
        rules.check_public(value)


def test_package_jobs():
    info = {'requirements': True, 'collectstatic': True}
    line, text = rules.shell_action('3.14', 'deploy', info=info, kind='wsgi')
    assert line.index('-m venv venv') < line.index('-r requirements.txt') < line.index('import gunicorn') < line.index('collectstatic')
    assert text == 'pip install -r requirements.txt && manage.py collectstatic'
    assert 'collectstatic' not in rules.shell_action('3.14', 'install', info=info)[0]
    assert 'uvicorn[standard]' in rules.shell_action('3.14', 'install', kind='asgi')[0]
    assert 'gunicorn' not in rules.shell_action('3.14', 'install', info=info, kind='file')[0]
    for value in ('a;b', '$(id)', '-r x', 'x==`id`', '../x', 'a b', "x'", 'git+https://x', 'x @ https://y'):
        with pytest.raises(rules.NodeError):
            rules.shell_action('3.14', 'add', value)
    with pytest.raises(rules.NodeError):
        rules.shell_action('3.14', 'script', 'shell')
    assert rules.hint('Error: pg_config executable not found.') == 'psycopg2-binary'
    assert rules.hint('Exception: Can not find valid pkg-config name. MYSQLCLIENT_CFLAGS') == 'PyMySQL'
    assert rules.hint('ok') is None


@pytest.mark.parametrize('before,args,after', [
    (None, ('add', 'flask', 'flask==3.1'), 'flask==3.1\n'),
    ('Flask==2.0\n# not\nrequests\n', ('add', 'flask', 'flask==3.1'), '# not\nrequests\nflask==3.1\n'),
    ('Flask==2.0 ; python_version > "3"\n', ('add', 'flask', 'flask'), 'Flask==2.0 ; python_version > "3"\n'),
    ('Flask_Login\nflask\n', ('remove', 'flask-login', 'flask-login'), 'flask\n'),
    ('pytest==1.0  # eski\nx\n', ('update', 'pytest', 'pytest'), 'pytest==%s  # eski\nx\n' % pytest.__version__),
    ('pytest>=1.0\n', ('update', 'pytest', 'pytest'), 'pytest>=1.0\n')])
def test_requirements_follow_the_panel(tmp_path, before, args, after):
    if before is not None:
        (tmp_path / 'requirements.txt').write_text(before)
    subprocess.run([sys.executable, '-c', rules.REQUIREMENTS, *args], cwd=tmp_path, check=True)
    assert (tmp_path / 'requirements.txt').read_text() == after


# -- finding the application ----------------------------------------------------

MANAGE = "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'magaza.settings')\n"


@pytest.mark.parametrize('files,start', [
    ({'app.py': 'from flask import Flask\napp = Flask(__name__)\n'}, ['wsgi', 'app:app']),
    ({'main.py': 'import fastapi\napi: fastapi.FastAPI = fastapi.FastAPI(title="x")\n'}, ['asgi', 'main:api']),
    ({'site/__init__.py': 'from flask import Flask\ndef create_app(config=None):\n    app = Flask(__name__)\n    return app\n', 'requirements.txt': 'flask'}, ['wsgi', 'site:create_app()']),
    ({'src/main.py': 'from fastapi import FastAPI\napp = FastAPI()\n', 'pyproject.toml': ''}, ['asgi', 'src.main:app']),
    ({'manage.py': MANAGE, 'magaza/wsgi.py': 'application = 1\n', 'magaza/settings.py': ''}, ['wsgi', 'magaza.wsgi:application']),
    ({'manage.py': MANAGE, 'magaza/wsgi.py': '', 'magaza/asgi.py': '', 'requirements.txt': 'Django\nchannels\n'}, ['asgi', 'magaza.asgi:application']),
    ({'app.py': rules.STARTER}, ['file', 'app.py']),
    ({'tools.py': 'x = 1\n', 'venv/app.py': 'app = Flask(__name__)\n'}, None),
    ({'app.py': '# app = Flask(__name__)\n'}, None)])
def test_the_application_is_found(tmp_path, files, start):
    assert rules.describe(write(tmp_path, files), '')['start'] == start


def test_what_a_folder_has(tmp_path):
    base = write(tmp_path, {'manage.py': MANAGE, 'magaza/wsgi.py': '', 'requirements.txt': '\ufeffDjango>=5  # x\n-r baska.txt\npsycopg[binary] ; python_version > "3"\n',
                            'magaza/settings.py': "STATIC_ROOT = BASE_DIR / 'staticfiles'\nMEDIA_ROOT = os.path.join(BASE_DIR, 'yukle', 'resim/')  # x\n"})
    info = rules.describe(base, '')
    assert (info['needs'], info['uses'], info['collectstatic'], info['static'], info['media']) == (2, ['django'], True, '/staticfiles', '/yukle/resim')
    assert [name for name, _ in info['scripts']] == ['migrate', 'collectstatic', 'check'] and info['installed'] is False
    (tmp_path / 'magaza/settings.py').write_text('STATIC_ROOT = env("X")\nMEDIA_ROOT = "/var/www"\nMEDIA_ROOT = BASE_DIR / "../.."\n')
    info = rules.describe(base, '')
    assert (info['collectstatic'], info['static'], info['media']) == (True, '', '')
    (tmp_path / 'bos').mkdir()
    assert rules.describe(base, '/bos') is None and rules.describe(base, '/yok') is None


def test_packages_of_the_project(tmp_path):
    place = 'venv/lib/python3.14/site-packages/'
    base = write(tmp_path, {'requirements.txt': 'Flask==3.1\nyok\n', place + 'flask-3.1.0.dist-info/METADATA': 'Name: Flask\nVersion: 3.1.0\nSummary: Web\n\nVersion: 9\n',
                            place + 'click-8.dist-info/METADATA': 'Name: click\nVersion: 8.1\n'})
    assert [(item['name'], item['version'], item['wanted']) for item in rules.modules(base)] == [
        ('Flask', '3.1.0', '==3.1'), ('yok', None, ''), ('click', '8.1', None)]


def test_a_requirements_file_of_windows_is_read(tmp_path):
    (tmp_path / 'requirements.txt').write_bytes('Flask==3.1\r\nrequests\r\n'.encode('utf-16'))
    assert rules.requirement_rows(str(tmp_path)) == [('flask', '==3.1'), ('requests', '')]


# -- unit, PM2 configuration, nginx ----------------------------------------------

@pytest.fixture
def host(monkeypatch, tmp_path):
    monkeypatch.setattr(h, 'installed', lambda: {24: [(24, 12, 0)], 26: [(26, 15, 1)]})
    monkeypatch.setattr(h.py, 'installed', lambda root=None: {'3.14': [(3, 14, 11), (3, 14, 9)]})
    monkeypatch.setattr(h, 'ETC', tmp_path)
    monkeypatch.setattr(h, 'STATE', tmp_path / 'state')
    monkeypatch.setattr(h, 'LIVE', tmp_path / 'live')
    monkeypatch.setattr(h.os, 'fchown', lambda *a: None)
    monkeypatch.setattr(h, 'as_site', lambda site, work, seconds=15: json.loads(json.dumps(work())))
    return tmp_path


def test_python_runs_in_the_same_sandbox(host):
    lines = h.render_unit(SITE).splitlines()
    for line in ('User=' + USER, 'NoNewPrivileges=yes', 'ProtectSystem=strict', 'ProtectHome=tmpfs', 'MemoryMax=768M',
                 'Environment=VIRTUAL_ENV=%s/venv' % SITE['project'], 'Description=Python application of app.test'):
        assert line in lines, line
    start = next(line for line in lines if line.startswith('ExecStart='))
    assert '/v24.12.0/bin/node ' in start                   # installing Node.js 28 restarts nothing here
    assert ' -/opt/katman-python ' in next(line for line in lines if line.startswith('BindReadOnlyPaths='))
    path = next(line for line in lines if line.startswith('Environment=PATH='))
    assert path.startswith('Environment=PATH=%s/venv/bin:/opt/katman-python/3.14/bin:' % SITE['project'])


def test_the_configuration_of_a_python_application(host):
    (host / (USER + '.env')).write_text('SECRET_KEY=gizli$HOME\n')
    data = json.loads(h.render_config(SITE))
    assert data['python'] == '3.14.11'                      # a newer patch release starts it again
    assert data['app']['env'] == {'HOST': '127.0.0.1', 'SECRET_KEY': 'gizli$HOME', 'PORT': '3000'}
    assert data['app']['args'][0] == '-c' and '--workers 2 ' in data['app']['args'][1] and data['app']['instances'] == 1
    assert 'gizli' not in h.render_unit(SITE)
    with pytest.raises(h.TaskError, match='no_version|Python 3.12'):
        h.render_unit(dict(SITE, major='3.12'))


VHOST = '''server {
  location @reverse_proxy {
    proxy_pass http://127.0.0.1:25976;
  }
  location / {
    try_files $uri @reverse_proxy;
  }
}
'''


def test_only_the_two_folders_are_served_by_nginx():
    files = rules.static_block('/home/x/htdocs/app.test', '/staticfiles', '/media')
    text = h.render_web(VHOST, 'http://127.0.0.1:3000', files)
    assert 'location ^~ /static/ {\n    alias /home/x/htdocs/app.test/staticfiles/;' in text and 'location ^~ /media/ {' in text
    assert text.count('disable_symlinks if_not_owner') == 2 and text.count('deny all') == 2
    assert text.count('{') == text.count('}')
    assert h.render_web(text, 'http://127.0.0.1:3000', files) == text
    assert 'KATMAN APP FILES' not in h.render_web(text, 'http://127.0.0.1:3000')
    assert rules.static_block('/x', '', '') == ''


def test_a_project_that_starts_by_itself_is_looked_at_again(host, monkeypatch):
    asked = []
    monkeypatch.setattr(h, 'psql', asked.append)
    project = host / 'p'
    site = dict(SITE, project=write(project, {'main.py': 'app = FastAPI()\n'}))
    new = h.settle_start(site)
    assert (new['kind'], new['value']) == ('asgi', 'main:app') and 'start_auto' in asked[0]
    assert h.settle_start(new) == new and len(asked) == 1
    assert h.settle_start(dict(site, auto=False)) == dict(site, auto=False) and len(asked) == 1
    (project / 'main.py').write_text('x')                   # nothing found: what it was stays
    assert h.settle_start(new) == new


def test_folders_and_first_page(host):
    project = host / 'p'
    write(project, {'api/app.py': 'app = Flask(__name__)\n', 'venv/lib/x.py': '', 'static/a.py': ''})
    root, api = h.folders(dict(SITE, project=str(project)))
    assert root['missing'] and (api['path'], api['start']) == ('/api', ['wsgi', 'app:app'])
    assert h.starter(dict(SITE, project=str(project))) is False
    empty = host / 'bos'
    (empty / '.well-known').mkdir(parents=True)
    assert h.starter(dict(SITE, project=str(empty))) is True
    assert sorted(name for name in os.listdir(empty) if name != '.well-known') == ['app.py', 'welcome.html']


def test_the_first_page_answers(tmp_path):
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    (tmp_path / 'app.py').write_text(rules.STARTER)
    (tmp_path / 'welcome.html').write_text('Yeni site: hazır')
    process = subprocess.Popen([sys.executable, 'app.py'], cwd=tmp_path, env={'PORT': str(port)}, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                client = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                client.request('GET', '/')
                answer = client.getresponse()
                break
            except OSError:
                time.sleep(0.1)
        assert answer.status == 200 and 'Yeni site: hazır' in answer.read().decode()
    finally:
        process.kill()
        process.wait()


@pytest.mark.skipif(not shutil.which('bash'), reason='bash is needed')
def test_a_venv_of_another_machine_is_made_again(tmp_path):
    """The venv that came with an upload does not run here."""
    base = tmp_path / 'opt'
    (base / '3.14/bin').mkdir(parents=True)
    fake = base / '3.14/bin/python3'
    fake.write_text('#!/bin/sh\nmkdir -p "$3/bin" && echo yeni > "$3/mark"\n')
    fake.chmod(0o755)
    line = rules.venv_line('3.14').replace(rules.ROOT, str(base))
    write(tmp_path, {'venv/bin/python': 'windows', 'venv/mark': 'eski'})
    subprocess.run(['bash', '-c', line], cwd=tmp_path, check=True)
    assert (tmp_path / 'venv/mark').read_text() == 'yeni\n'
