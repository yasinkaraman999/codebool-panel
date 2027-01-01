"""Node.js sites: input rules, unit and nginx text, state, code from Git
(node_rules.py, ops/cloudpanel-node, git_deploy_api.node_runner)."""
import importlib.machinery
import importlib.util
import io
import json
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))

import git_deploy_api  # noqa: E402
import node_rules as rules  # noqa: E402


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace('-', '_') + '_test', str(ROOT / 'ops' / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    return module


h = load('cloudpanel-node')
USER = 'ks11f326c0689b4654af'
SITE = {'site': '11f326c0-689b-4654-af9c-cbb19ca12f58', 'runtime': 'node', 'user': USER, 'uid': 1010, 'gid': 1010, 'domain': 'app.test',
        'project': '/home/%s/htdocs/app.test' % USER, 'state': 'ready', 'active': True, 'enabled': True, 'major': 24,
        'folder': '', 'kind': 'script', 'value': 'start', 'manager': 'npm', 'port': 3000, 'instances': 1,
        'memory': 512, 'cpu': 500}


@pytest.fixture
def host(monkeypatch, tmp_path):
    monkeypatch.setattr(h, 'installed', lambda: {24: [(24, 12, 0), (24, 1, 0)]})
    monkeypatch.setattr(h, 'ETC', tmp_path)
    monkeypatch.setattr(h, 'STATE', tmp_path / 'state')
    monkeypatch.setattr(h, 'LIVE', tmp_path / 'live')
    monkeypatch.setattr(h.os, 'fchown', lambda *a: None)
    monkeypatch.setattr(h, 'as_site', lambda site, work, seconds=15: json.loads(json.dumps(work())))
    return tmp_path


# -- rules --------------------------------------------------------------------

def test_ports_are_the_ones_of_docker_applications():
    apps = load('cloudpanel-apps')
    assert (rules.PORT_BANDS, rules.PORT_DENY) == (apps.PORT_BANDS, apps.PORT_DENY)
    assert rules.valid_port(3000) and rules.valid_port(65535)
    for port in (80, 3306, 11000, 20001, 29999, 65536, True, '3000'):
        assert not rules.valid_port(port)


def test_environment_lines_are_read_like_a_dotenv_file():
    text = '# yorum\nexport A=1\nB="x # y\\nz"\nC=\'tek\'\nD=a b # not\nE=\nURL=mysql://u:p#1@127.0.0.1/db\n'
    assert rules.parse_env(text) == {'A': '1', 'B': 'x # y\nz', 'C': 'tek', 'D': 'a b', 'E': '',
                                     'URL': 'mysql://u:p#1@127.0.0.1/db'}
    for bad in ('PORT=1', 'bozuk', '1A=2', 'A B=1', 'X=' + 'a' * 20000):
        with pytest.raises(rules.NodeError):
            rules.parse_env(bad)


@pytest.mark.parametrize('kind,value', [('file', '../x.js'), ('file', '/etc/x.js'), ('file', 'x.sh'), ('file', '-r.js'),
                                        ('script', 'a b'), ('script', '--x'), ('command', 'a\nb'), ('command', ''), ('x', 'a')])
def test_bad_start_settings(kind, value):
    with pytest.raises(rules.NodeError):
        rules.check_start(kind, value, 1)


def test_only_a_file_runs_in_several_copies():
    assert rules.check_start('file', 'dist/main.js', 4) == 'dist/main.js'
    with pytest.raises(rules.NodeError):
        rules.check_start('script', 'start', 2)


def test_package_jobs(tmp_path):
    line, text = rules.shell_action('npm', 'deploy', has_build=True)
    assert line.startswith('rm -f -- package-lock.json yarn.lock pnpm-lock.yaml && ')
    assert '|| rm -rf node_modules; } && npm install' in line
    clean = line.split(' && npm install')[0]
    for marks, stays in (([], False), (['.package-lock.json', '.modules.yaml'], False), (['.package-lock.json'], True)):
        modules = tmp_path / 'node_modules'
        modules.mkdir(exist_ok=True)
        for mark in marks:
            (modules / mark).touch()
        subprocess.run(['/bin/bash', '-c', clean], cwd=tmp_path, check=True)
        assert modules.exists() is stays, marks
    assert text == 'npm install --include=dev && npm run build'
    assert rules.shell_action('pnpm', 'deploy')[1] == 'pnpm install --prod=false'
    assert rules.shell_action('yarn', 'add', '@types/node@24', True)[0] == 'yarn add -D @types/node@24'
    assert rules.shell_action('npm', 'update', 'express')[0] == 'npm install express@latest'
    for value in ('a;b', '$(id)', '--global', 'x@`id`', '../x', 'a b'):
        with pytest.raises(rules.NodeError):
            rules.shell_action('npm', 'add', value)
    with pytest.raises(rules.NodeError):
        rules.shell_action('npm', 'script', 'x && id')


# -- unit, PM2 configuration, nginx ---------------------------------------------

def test_the_application_runs_as_its_own_user_in_the_sandbox(host):
    lines = h.render_unit(SITE).splitlines()
    for line in ('User=' + USER, 'Slice=cloudpanel-%s.slice' % USER, 'NoNewPrivileges=yes', 'ProtectSystem=strict',
                 'ProtectHome=tmpfs', 'BindPaths=/home/%s -%s/live/%s' % (USER, host, USER), 'MemoryMax=768M', 'CPUQuota=100%',
                 'WorkingDirectory=' + SITE['project'], 'Restart=always',
                 'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK'):          # os.networkInterfaces()
        assert line in lines, line
    start = [line for line in lines if line.startswith('ExecStart=')]
    assert len(start) == 1 and '/v24.12.0/bin/node /usr/local/lib/cloudpanel/katman-pm2.js' in start[0]
    assert '/var/lib/katman-node' in next(line for line in lines if line.startswith('InaccessiblePaths='))


def test_secrets_are_only_in_the_configuration_of_the_site(host):
    (host / (USER + '.env')).write_text('SECRET=gizli$HOME\nHOST=0.0.0.0\n')
    app = json.loads(h.render_config(SITE))['app']
    assert app['env'] == {'NODE_ENV': 'production', 'HOST': '0.0.0.0', 'HOSTNAME': '127.0.0.1', 'SECRET': 'gizli$HOME', 'PORT': '3000'}
    assert app['args'] == ['-c', 'exec npm run start'] and app['instances'] == 1
    assert 'gizli' not in h.render_unit(SITE)
    argv, secret = h.command(SITE, 'katman-nodecmd-x', 'npm run build')
    assert 'gizli' not in ' '.join(argv) and argv[-3:] == ['/bin/bash', '-c', 'npm run build']
    assert 'SECRET="gizli\\$HOME"' in secret.read_text() and secret.stat().st_mode & 0o777 == 0o600


def test_copies_share_the_port_through_the_cluster(host):
    app = json.loads(h.render_config(dict(SITE, kind='file', value='dist/main.js', instances=3)))['app']
    assert (app['script'], app['exec_mode'], app['instances'], app['max_memory_restart']) == ('./dist/main.js', 'cluster', 3, '512M')


def test_a_version_that_is_not_installed_is_refused(host):
    with pytest.raises(h.TaskError, match='no_version|Node.js 20'):
        h.render_unit(dict(SITE, major=20))


VHOST = '''server {
  location @reverse_proxy {
    proxy_pass http://127.0.0.1:25976;
  }
  location ^~ /.well-known {
    try_files $uri @reverse_proxy;
  }
  location / {
    try_files $uri @reverse_proxy;
  }
# BEGIN KATMAN SLEEP GATE (managed; do not edit)
    auth_request /_katman_wake;
# END KATMAN SLEEP GATE
}
'''


def test_nginx_never_serves_the_project_itself():
    text = h.render_web(VHOST, 'http://127.0.0.1:3000')
    assert 'proxy_pass http://127.0.0.1:3000;' in text and 'KATMAN SLEEP' not in text and 'auth_request' not in text
    assert text.count('try_files $uri @reverse_proxy;') == 1            # only .well-known
    assert 'location / {\n    try_files "" @reverse_proxy;' in text
    assert h.render_web(text, 'http://127.0.0.1:3000') == text
    # A stopped application answers with a page, not nginx's bare 502.
    assert text.count('error_page 502 504 =503 @katman_app_down;') == 1
    assert text.index('@katman_app_down {') < text.index('location @reverse_proxy {')
    assert '}}' not in h.DOWN and '{{' not in h.DOWN          # CloudPanel's own placeholders
    for broken in (VHOST.replace('@reverse_proxy {', '@x {'), VHOST.replace('location / {\n    try_files $uri', 'location / {\n    try_files $uri $uri/')):
        with pytest.raises(h.TaskError):
            h.render_web(broken, 'http://127.0.0.1:3000')


# -- state ----------------------------------------------------------------------

LOADED = time.time()


def process(age, restarts=0, online=True):
    return {'online': online, 'since': time.time() - age, 'restarts': restarts}


@pytest.mark.parametrize('change,active,processes,ports,state', [
    ({'enabled': False}, True, [process(50)], [(3000, '0100007F')], 'stopped'),
    ({'active': False}, True, [process(50)], [], 'stopped'),
    ({}, False, [], [], 'starting'),
    ({}, True, [process(5)], [], 'starting'),
    ({}, True, [process(50)], [(3000, '0100007F')], 'running'),
    ({}, True, [process(50)], [(3000, '0' * 32)], 'running'),
    ({}, True, [process(50)], [(3000, '1200A8C0')], 'no_port'),
    ({}, True, [process(50)], [(4000, '0100007F')], 'no_port'),
    ({}, True, [process(2, 5)], [], 'crashing'),
    ({}, True, [process(50, 9, False)], [], 'crashing'),
])
def test_state(change, active, processes, ports, state, monkeypatch):
    # The process ages above were taken when this file was loaded.
    monkeypatch.setattr(h.time, 'time', lambda: LOADED)
    assert h.verdict(dict(SITE, **change), active, processes, ports) == state


def test_the_status_file_of_a_site_is_not_trusted(host):
    folder = host / 'live' / USER
    folder.mkdir(parents=True)
    path = folder / 'status.json'
    for text in ('', '[]', '{"processes":5}', '{"processes":[1]}', '[' * 20000):
        path.write_text(text)
        assert h.pm2_state(USER) == []
    path.write_text(json.dumps({'processes': [{'id': 0, 'pid': '<b>', 'restarts': 2, 'state': 'online', 'x': 'y'}]}))
    assert h.pm2_state(USER) == [{'id': 0, 'pid': None, 'restarts': 2, 'since': None, 'exit': None, 'online': True}]
    path.unlink()
    path.symlink_to('/etc/passwd')
    assert h.pm2_state(USER) == []


def test_folders_with_a_package_json(host):
    project = host / 'p'
    (project / 'server' / 'node_modules' / 'x').mkdir(parents=True)
    (project / 'server' / 'package.json').write_text(json.dumps({
        'name': 'api', 'main': './index.js', 'scripts': {'start': 'node .', 'x y': '1'}, 'dependencies': {'express': '5'}}))
    (project / 'server' / 'index.js').write_text('')
    (project / 'server' / 'yarn.lock').write_text('')
    (project / 'server' / 'node_modules' / 'x' / 'package.json').write_text('{}')
    root, server = h.folders(dict(SITE, project=str(project)))
    assert root['missing'] and root['path'] == ''
    assert (server['path'], server['name'], server['files'], server['locks'], server['installed'], server['needs']) == (
        '/server', 'api', ['index.js'], ['yarn.lock'], True, 1)
    assert server['scripts'] == [['start', 'node .']] and server['uses'] == ['express']


# -- code from Git ----------------------------------------------------------------

def test_a_new_commit_replaces_only_the_files_of_the_last_one(host):
    project = host / 'p'
    project.mkdir()
    (project / 'server.js').write_text(h.STARTER)
    (project / '.env').write_text('A=1')
    site = dict(SITE, project=str(project))

    def push(files):
        folder = h.state_dir(site['site'])
        with tarfile.open(folder / 'source.tar', 'w') as archive:
            for name, text in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(text)
                archive.addfile(info, io.BytesIO(text.encode()))
        return h.unpack(site)
    assert push({'package.json': '{}', 'src/old/a.js': '1', '../out.js': 'x', '.well-known/x': 'x'}) == 2
    assert not (project / 'server.js').exists() and not (host / 'out.js').exists()
    (project / 'uploads').mkdir()
    (project / 'uploads' / 'a.png').write_text('p')
    assert push({'package.json': '{"a":1}', 'src/b.js': '2'}) == 2
    assert not (project / 'src' / 'old').exists() and (project / 'src' / 'b.js').read_text() == '2'
    assert (project / '.env').exists() and (project / 'uploads' / 'a.png').exists()


@pytest.mark.parametrize('answers,ready,text', [
    ([{'run': {'status': 'running'}}, {'run': {'status': 'ok', 'output': 'kuruldu'}, 'state': 'running'}], True, 'kuruldu'),
    ([{'run': {'status': 'failed', 'output': 'npm hata'}, 'state': 'running'}], False, 'npm hata'),
    ([{'run': {'status': 'ok', 'output': ''}, 'state': 'crashing', 'tail': 'Error: x'}], False, 'Error: x'),
    ([{'run': {'status': 'ok', 'output': ''}, 'state': 'starting'}, {'run': {'status': 'ok'}, 'state': 'running'}], True, ''),
])
def test_deployment_waits_for_install_build_and_the_application(answers, ready, text):
    calls = []

    def call(verb, payload):
        calls.append(verb)
        return {'status': 'ok'} if verb == 'deploy' else answers.pop(0)
    report = git_deploy_api.node_runner('r', 'j', SITE['site'], call=call, pause=0)
    assert calls[0] == 'deploy' and (report['status'] == 'ready') is ready and text in report['logs']


def test_deployment_reports_why_it_could_not_start():
    report = git_deploy_api.node_runner('r', 'j', SITE['site'], pause=0,
                                        call=lambda verb, payload: {'status': 'error', 'code': 'busy', 'message': 'Meşgul'})
    assert (report['status'], report['stage'], report['logs']) == ('failed', 'publish', 'Meşgul')


@pytest.mark.parametrize('runtime,action,enabled,code,opened,restarted', [
    ('node', 'deploy', False, 0, 'site_node_apps', True), ('python', 'deploy', False, 0, 'site_python_apps', True),
    ('node', 'deploy', True, 0, None, True), ('node', 'deploy', False, 1, None, False),
    ('node', 'git', False, 0, None, False), ('node', 'git', True, 0, None, True), ('node', 'install', False, 0, None, False)])
def test_the_install_button_opens_a_stopped_application(host, monkeypatch, runtime, action, enabled, code, opened, restarted):
    site, asked, again = dict(SITE, runtime=runtime, enabled=enabled), [], []
    state = h.state_dir(site['site'])
    state.mkdir(parents=True, exist_ok=True)
    (state / 'run.json').write_text(json.dumps({'action': action, 'line': 'x', 'started_at': 1}))
    monkeypatch.setattr(h, 'load_site', lambda site_id, active=True: dict(site))
    monkeypatch.setattr(h, 'run', lambda argv, **k: subprocess.CompletedProcess(argv, 0, b'success\n', b''))
    monkeypatch.setattr(h, 'command', lambda *a: (['/bin/sh', '-c', 'echo tamam; exit %d' % code], None))
    monkeypatch.setattr(h, 'unpack', lambda site: 3)
    monkeypatch.setattr(h, 'settle_start', lambda site: site)
    monkeypatch.setattr(h, 'shell_line', lambda site, action: ('x', 'x'))
    monkeypatch.setattr(h, 'psql', asked.append)
    monkeypatch.setattr(h, 'restart', again.append)
    h.supervise(site['site'])
    assert (len(asked) == 1 and 'UPDATE %s SET enabled=true' % opened in asked[0]) if opened else asked == []
    assert bool(again) is restarted
    assert json.loads((state / 'run.json').read_text())['status'] == ('ok' if code == 0 else 'failed')


def test_node_install_empties_the_cache_but_keeps_its_folder():
    """The owner of the versions may not remove .cache itself: every install ended as failed."""
    text = (Path(__file__).parents[1] / 'ops/cloudpanel-node').read_text()
    assert '&& nvm cache clear' not in text and '&& rm -rf -- "$NVM_DIR"/.cache/*' in text
