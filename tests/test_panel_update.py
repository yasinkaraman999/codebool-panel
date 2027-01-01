"""Self-update of the panel: signature, unpacking, order of the steps, the way back."""
import importlib.util
import io
import json
import subprocess
import tarfile
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def notes(*versions, **extra):
    return [{'version': v, 'date': '2027-01-02', 'title': '', 'added': ['x'], **extra} for v in versions]


def package(version, name=None, extra=()):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w:gz') as tar:
        files = {'ops/deploy-control-api.sh': b'#', 'services/control-api/migrations/001_a.sql': b'', 'services/control-api/releases.json': json.dumps(notes(version)).encode()}
        for path, data in files.items():
            info = tarfile.TarInfo('codebool-panel-%s/%s' % (name or version, path))
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info in extra:
            tar.addfile(info)
    return raw.getvalue()


@pytest.fixture
def pu(tmp_path, monkeypatch):
    """The module with every path in tmp_path and a release server that is a folder."""
    module = load('panel_update_test', 'ops/panel_update.py')
    state, api = tmp_path / 'state', tmp_path / 'api'
    api.mkdir()
    (api / 'releases.json').write_text(json.dumps(notes('1.0.0')))
    for name, value in {'STATE': state, 'AVAILABLE': state / 'available.json', 'INSTALLED': state / 'installed.tar.gz',
                        'ROLLBACK': state / 'rollback.tar.gz', 'WORK': state / 'work', 'API': api, 'DUMPS': tmp_path / 'dumps',
                        'SOURCE_FILE': tmp_path / 'source', 'MIN_FREE': 0}.items():
        monkeypatch.setattr(module, name, value)
    state.mkdir()
    (tmp_path / 'dumps').mkdir()
    (tmp_path / 'www').mkdir()
    (tmp_path / 'source').write_text('file://%s/www' % tmp_path)
    monkeypatch.setattr(module, 'signed', lambda text, signature, signers=None: signature == b'good')
    return module


def publish(tmp_path, *versions, signature=b'good', **extra):
    import hashlib
    data = package(versions[0])
    name = 'codebool-panel-%s.tar.gz' % versions[0]
    (tmp_path / 'www' / name).write_bytes(data)
    (tmp_path / 'www' / 'release.json').write_text(json.dumps({
        'format': 1, 'version': versions[0], 'file': name, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
        'releases': notes(*versions, **extra)}))
    (tmp_path / 'www' / 'release.json.sig').write_bytes(signature)


@pytest.mark.skipif(not Path('/usr/bin/ssh-keygen').exists(), reason='ssh-keygen needed')
def test_real_signature(tmp_path, monkeypatch):
    module = load('panel_update_sig', 'ops/panel_update.py')
    monkeypatch.setattr(module, 'WORK', tmp_path / 'work')
    key = tmp_path / 'key'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
    signers = tmp_path / 'signers'
    signers.write_text('codebool-panel namespaces="codebool-panel-update" ' + key.with_suffix('.pub').read_text())
    (tmp_path / 'm').write_bytes(b'{}')

    def sign(namespace):
        (tmp_path / 'm.sig').unlink(missing_ok=True)
        subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-f', str(key), '-n', namespace, str(tmp_path / 'm')], check=True, capture_output=True)
        return (tmp_path / 'm.sig').read_bytes()
    good = sign('codebool-panel-update')
    assert module.signed(b'{}', good, signers)
    assert not module.signed(b'{} ', good, signers)
    assert not module.signed(b'{}', good, ROOT / 'ops' / 'release-signers')
    assert not module.signed(b'{}', sign('file'), signers)


def test_check_writes_what_the_api_reads(pu, tmp_path):
    publish(tmp_path, '1.1.0', '1.0.0')
    assert pu.check() == {'ok': True, 'version': '1.1.0', 'new': True}
    assert json.loads(pu.AVAILABLE.read_text())['releases'][0]['version'] == '1.1.0'
    publish(tmp_path, '1.2.0', '1.0.0', signature=b'bad')
    assert pu.check()['ok'] is False
    kept = json.loads(pu.AVAILABLE.read_text())
    assert kept['ok'] is False and kept['version'] == '1.1.0'      # an unsigned answer changes nothing
    (tmp_path / 'source').write_text('http://example.com/')
    assert pu.check()['ok'] is False


@pytest.mark.parametrize('name,kind', [('../evil', tarfile.REGTYPE), ('/etc/evil', tarfile.REGTYPE), ('codebool-panel-1.1.0/l', tarfile.SYMTYPE)])
def test_unpack_stays_inside(pu, tmp_path, name, kind):
    if not hasattr(tarfile, 'data_filter'):
        pytest.skip('python without tar filters')
    info = tarfile.TarInfo(name)
    info.type, info.linkname = kind, '/etc/passwd'
    (tmp_path / 'p.tgz').write_bytes(package('1.1.0', extra=[info]))
    try:
        pu.unpack(tmp_path / 'p.tgz', tmp_path / 'out')
    except pu.UpdateError:
        pass
    assert not (tmp_path / 'evil').exists() and not Path('/etc/evil').exists()
    assert not (tmp_path / 'out/codebool-panel-1.1.0/l').is_symlink()


class Shell:
    def __init__(self, tmp_path):
        self.log_path = tmp_path / 'logs' / 'x.log'
        self.ran = []

    def write_log(self, text):
        pass

    def capture(self, argv, timeout=60, env=None):
        return 0, ''

    def logged(self, argv, timeout, env=None):
        self.ran.append(argv[1] if argv[0].endswith('bash') else ' '.join(argv[1:]))
        return 0, ''


class Job:
    def __init__(self, tmp_path, steps):
        self.path, self.shell = tmp_path / 'jobs' / 'x.json', Shell(tmp_path)
        self.data = {'summary': {}, 'steps': [{'id': s, 'name': n, 'state': 'pending', 'detail': ''} for s, n in steps]}

    def save(self):
        pass

    def begin(self, sid):
        pass

    def end(self, sid, state, detail=''):
        next(s for s in self.data['steps'] if s['id'] == sid).update(state=state, detail=detail)

    def finish(self, state, code):
        self.data['state'] = state


@pytest.fixture
def updater(pu, tmp_path, monkeypatch):
    """An updater whose deploy installs the version of the tree it is given."""
    job = Job(tmp_path, pu.PANEL_STEPS)
    world = types.SimpleNamespace(schema='101|101', sites={'a.test': 200}, fail=set(), restored=[], deployed=[])
    flag = tmp_path / 'reboot-required'
    tools = types.SimpleNamespace(ENV={}, SYSTEMCTL='/x/systemctl', CURL='curl', REBOOT_FLAG=flag, prune=lambda *a: None,
                                  site_hosts=lambda: list(world.sites), probe_sites=lambda sh, hosts: dict(world.sites),
                                  regressions=load_runner().regressions)
    up = pu.PanelUpdater(job, tools, sleep=lambda s: None)

    def deploy(tree):
        version = json.loads((tree / 'services/control-api/releases.json').read_text())[0]['version']
        world.deployed.append(version)
        (pu.DUMPS / ('pre-provisioning-%d.dump' % len(world.deployed))).write_text('d')
        (pu.API / 'migrations').mkdir(exist_ok=True)
        for sql in (tree / 'services/control-api/migrations').iterdir():
            (pu.API / 'migrations' / sql.name).write_bytes(sql.read_bytes())
        if version == '1.1.0':
            (pu.API / 'migrations' / '002_b.sql').write_text('')
            world.schema = '102|102'
            if 'deploy' in world.fail:
                return 1
            if 'site' in world.fail:
                world.sites = {'a.test': 502}
        elif 'rollback' in world.fail:
            return 1
        (pu.API / 'releases.json').write_text(json.dumps(notes(version)))
        return 0
    monkeypatch.setattr(up, 'deploy', deploy)
    monkeypatch.setattr(pu, 'schema_state', lambda: world.schema)
    monkeypatch.setattr(pu, 'restore_database', lambda dump: world.restored.append(dump.name))
    pu.INSTALLED.write_bytes(package('1.0.0'))
    publish(tmp_path, '1.1.0', '1.0.0')
    return up, job, world


def load_runner():
    from importlib.machinery import SourceFileLoader
    loader = SourceFileLoader('update_runner_test', str(ROOT / 'ops' / 'cloudpanel-update-runner'))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


needs_filter = pytest.mark.skipif(not hasattr(tarfile, 'data_filter'), reason='python without tar filters')


@needs_filter
def test_good_update(updater, pu):
    up, job, world = updater
    assert up.run() == 0
    assert job.data['state'] == 'ok' and all(s['state'] == 'ok' for s in job.data['steps'])
    assert world.deployed == ['1.1.0'] and not world.restored
    assert pu.installed_version() == '1.1.0' and not pu.WORK.exists()
    assert job.data['summary']['reboot_required'] is False


@needs_filter
def test_reboot_is_announced_not_done(updater, tmp_path):
    up, job, _world = updater
    publish(tmp_path, '1.1.0', '1.0.0', reboot=True)
    assert up.run() == 0
    assert job.data['summary']['release_reboot'] is True and up.tools.REBOOT_FLAG.exists()
    assert not [line for line in job.shell.ran if 'reboot' in line]


@needs_filter
@pytest.mark.parametrize('fault', ['deploy', 'site'])
def test_failed_update_goes_back_with_its_database(updater, pu, fault):
    up, job, world = updater
    world.fail = {fault}
    assert up.run() == 1
    assert world.deployed == ['1.1.0', '1.0.0']
    assert world.restored == ['pre-provisioning-1.dump']      # the dump of the failed deploy, not a later one
    # Left in place, the old version would apply it again (found on cp1, 2027-01-02).
    assert [p.name for p in (pu.API / 'migrations').iterdir()] == ['001_a.sql']
    assert job.data['summary']['rolled_back'] is True and pu.installed_version() == '1.0.0'
    assert job.data['steps'][-1]['id'] == 'rollback' and job.data['steps'][-1]['state'] == 'ok'


@needs_filter
def test_failed_way_back_says_what_to_do(updater):
    up, job, world = updater
    world.fail = {'deploy', 'rollback'}
    assert up.run() == 1
    assert 'rolled_back' not in job.data['summary'] and 'SSH' in job.data['summary']['attention'][0]


@needs_filter
@pytest.mark.parametrize('case', ['unsigned', 'older', 'changed', 'no copy'])
def test_refusals_touch_nothing(updater, pu, tmp_path, case):
    up, job, world = updater
    if case == 'unsigned':
        publish(tmp_path, '1.1.0', signature=b'bad')
    elif case == 'older':
        publish(tmp_path, '1.0.0')
    elif case == 'changed':
        path = tmp_path / 'www' / 'codebool-panel-1.1.0.tar.gz'
        path.write_bytes(path.read_bytes()[:-1] + b'x')
    else:
        pu.INSTALLED.unlink()
    assert up.run() == 1
    assert world.deployed == [] and job.data['summary']['unchanged'] is True
    assert 'rollback' not in [s['id'] for s in job.data['steps']]


@needs_filter
def test_saved_tree_comes_back(pu, tmp_path):
    source = tmp_path / 'src'
    for path in ('ops/deploy-control-api.sh', 'services/control-api/tests/t.py', 'services/control-api/.venv/x', 'tests/t.py', 'docs/PROGRESS.md'):
        (source / path).parent.mkdir(parents=True, exist_ok=True)
        (source / path).write_text('x')
    (source / 'services/control-api/releases.json').write_text(json.dumps(notes('1.0.0')))
    assert pu.save_tree(source) == '1.0.0'
    tree = pu.unpack(pu.INSTALLED, tmp_path / 'back')
    assert sorted(str(p.relative_to(tree)) for p in tree.rglob('*') if p.is_file()) == [
        'ops/deploy-control-api.sh', 'services/control-api/releases.json']


def test_wiring():
    deploy = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
    # The copy is stored only after every gate of the deploy passed.
    assert deploy.index('save-tree') > deploy.index('cloudpanel-metrics.service is not active')
    assert '^panel-check$' in (ROOT / 'services/control-api/sudoers').read_text()
