"""Customer self-service runs in the backup engine.

A customer run ("Şimdi yedek al") is a standalone full backup of one site:
its own files unit and its own databases, stored locally. It never advances
the incremental chain, never becomes the host `latest`, is excluded from the
global retention candidates and keeps only the newest three per site. The
`site-artifact-copy` verb hands the owner a decrypted copy of one of their
own artifacts.
"""
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
sys.path.insert(0, str(ROOT / 'tests'))

import backup_helper as bh  # noqa: E402
from test_backup_incremental import (  # noqa: E402
    DOMAIN, S1, UNIT, at, write_config, write_source)

S2 = 'bbbbbbbb-2222-4222-8222-222222222222'
UNIT2 = 'site-%s.tar.zst' % S2


class CustomerState(bh.NullState):
    def __init__(self, databases=None):
        self.databases = databases if databases is not None else {S1: ['appdb'], S2: ['otherdb']}
        self.pruned = []
        self.finished = []

    def site(self, site_id):
        if site_id == S1:
            return {'id': S1, 'kind': 'php', 'domain': DOMAIN, 'state': 'ready'}
        if site_id == S2:
            return {'id': S2, 'kind': 'dotnet', 'domain': 'two.example.test', 'state': 'ready'}
        raise bh.BackupError('not_found', 'site not found')

    def site_databases(self, site_id):
        return list(self.databases.get(site_id, []))

    def sites(self):
        return [{'id': S1, 'kind': 'php', 'domain': DOMAIN},
                {'id': S2, 'kind': 'dotnet', 'domain': 'two.example.test'}]

    def site_databases_map(self):
        return {key: list(value) for key, value in self.databases.items()}

    def mark_pruned(self, snapshot):
        self.pruned.append(snapshot)

    def finish(self, run_id, **fields):
        self.finished.append((run_id, fields))

    def snapshot_for(self, run_id):
        return ''


@pytest.fixture
def env(tmp_path):
    config_path = write_config(tmp_path, artifacts={
        'sites': True, 'docker_volumes': False, 'secrets': False, 'api_code': False,
        'control_db': False, 'mariadb': True, 'sqlite': False, 'pdns': False,
        'configs': True, 'mail': True})
    src = write_source(tmp_path)
    code = src / 'home' / ('ks' + S2.replace('-', '')[:18]) / 'htdocs' / 'two.example.test'
    code.mkdir(parents=True)
    (code / 'App.dll').write_text('x\n')
    cnf = tmp_path / 'mariadb-admin.cnf'
    cnf.write_text('[client]\nuser=root\n')
    config = bh.load_config(str(config_path))
    config.raw['mariadb_cnf'] = str(cnf)
    return {'tmp': tmp_path, 'config': config, 'state': tmp_path / 'chain-state'}


def take(env, when, state=None, **options):
    options.setdefault('trigger', 'manual')
    options['lock'] = str(env['tmp'] / 'backup.lock')
    result = bh.take_run(options, config=env['config'], executor=bh.RecordingExecutor(),
                         state=state if state is not None else CustomerState(), now=when,
                         state_dir=env['state'])
    assert result['status'] == 'succeeded', result
    return result


def manifest(result):
    return json.loads((Path(result['path']) / 'manifest.json').read_text())


def names(result):
    return sorted(item['name'] for item in manifest(result)['artifacts'] if item['status'] == 'ok')


def latest(env):
    return os.path.basename(os.path.realpath(Path(env['config'].root) / 'latest'))


# --------------------------------------------------------------------------- the run

def test_customer_run_holds_only_the_sites_unit_and_databases(env):
    server = take(env, at(0), type='full')
    assert 'configs.tar.zst' in names(server) and 'site-app.tar.zst' in names(server)
    state = CustomerState()
    result = take(env, at(1), state=state, trigger='customer', site_id=S1)
    assert names(result) == ['mariadb-appdb.sql.zst', UNIT]
    data = manifest(result)
    assert data['trigger'] == 'customer' and data['site_id'] == S1
    assert data['type'] == 'full' and data['storage'] == 'local'
    assert data['chain_id'] == result['snapshot'] and data['parent_run'] is None
    assert data['images'] == []
    assert result['site_id'] == S1 and result['location'] == 'local'
    # The DR entry point still points at the server-wide run.
    assert latest(env) == server['snapshot']
    run_id, fields = state.finished[-1]
    assert fields['classes'] == {result['snapshot']: 'manual'}
    assert {row['site_id'] for row in fields['coverage']} == {S1}


def test_customer_run_ignores_widened_stored_options(env):
    result = take(env, at(1), trigger='customer', site_id=S1, type='incremental',
                  storage='both', content={'config': True, 'mail': True, 'sites': True,
                                           'databases': True})
    assert manifest(result)['storage'] == 'local'
    assert names(result) == ['mariadb-appdb.sql.zst', UNIT]


def test_customer_run_without_own_databases_dumps_none(env):
    result = take(env, at(1), state=CustomerState({S1: []}), trigger='customer', site_id=S1)
    assert names(result) == [UNIT]


def test_customer_run_options_validate_the_site():
    with pytest.raises(bh.BackupError):
        bh.customer_run_options({'site_id': '../etc'})
    with pytest.raises(bh.BackupError):
        bh.customer_run_options({'site_id': S1, 'paths': ['/etc']})
    options = bh.customer_run_options({'site_id': S1, 'type': 'incremental', 'storage': 'remote'})
    assert options['type'] == 'full' and options['storage'] == 'local'
    assert options['content'] == {'config': False, 'mail': False, 'sites': True, 'databases': True}


def test_customer_runs_are_never_incremental_chain_parents(env):
    first = take(env, at(0), type='full')
    before = bh.load_chain_state(env['state'])
    take(env, at(1), trigger='customer', site_id=S1)
    assert bh.load_chain_state(env['state']) == before
    after = take(env, at(2), type='incremental')
    assert after['type'] == 'incremental'
    assert after['parent_run'] == first['snapshot']
    unit = next(item for item in manifest(after)['artifacts'] if item['name'] == UNIT)
    assert unit['level'] == 1 and unit['prev_run'] == first['snapshot']


def test_global_prune_candidates_exclude_customer_runs():
    infos = [bh.RunInfo('20261207T010000Z', trigger='schedule'),
             bh.RunInfo('20261207T020000Z', trigger='customer'),
             bh.RunInfo('20261207T030000Z', trigger='manual'),
             bh.RunInfo('20261207T040000Z')]
    kept = [info.snapshot for info in bh._global_prune_candidates(infos)]
    assert kept == ['20261207T010000Z', '20261207T030000Z', '20261207T040000Z']


def test_annotate_runs_reads_trigger_from_the_manifest(env):
    take(env, at(0), type='full')
    customer = take(env, at(1), trigger='customer', site_id=S1)
    infos = bh.annotate_runs(bh._scan_local_runs(env['config'].root), env['config'].root)
    by_snapshot = {info.snapshot: info for info in infos}
    assert by_snapshot[customer['snapshot']].trigger == 'customer'
    assert len(bh._global_prune_candidates(infos)) == 1


# --------------------------------------------------------------------------- retention

def test_retention_keeps_newest_three_customer_runs_per_site(env):
    server = take(env, at(0), type='full')
    state = CustomerState()
    other = take(env, at(1), state=state, trigger='customer', site_id=S2)
    snaps = [take(env, at(2 + index), state=state, trigger='customer', site_id=S1)['snapshot']
             for index in range(3)]
    assert state.pruned == []
    fourth = take(env, at(6), state=state, trigger='customer', site_id=S1)
    assert fourth['pruned'] == [snaps[0]]
    assert state.pruned == [snaps[0]]
    runs = Path(env['config'].root) / 'runs'
    assert not (runs / snaps[0]).exists()
    for snapshot in snaps[1:] + [fourth['snapshot'], other['snapshot'], server['snapshot']]:
        assert (runs / snapshot).is_dir(), snapshot
    assert bh.customer_runs_on_disk(env['config'].root, S1) == sorted(
        snaps[1:] + [fourth['snapshot']], reverse=True)
    assert bh.customer_runs_on_disk(env['config'].root, S2) == [other['snapshot']]


def test_prune_customer_runs_validates_site_id(env):
    with pytest.raises(bh.BackupError):
        bh.prune_customer_runs(env['config'].root, CustomerState(), '../x')


def test_latest_never_repoints_to_a_customer_run(env):
    server = take(env, at(0), type='full')
    customer = take(env, at(1), trigger='customer', site_id=S1)
    assert bh._repoint_latest(env['config'].root) == server['snapshot']
    bh._delete_local_run(env['config'].root, server['snapshot'])
    assert bh._repoint_latest(env['config'].root) is None
    assert not (Path(env['config'].root) / 'latest').exists()
    assert (Path(env['config'].root) / 'runs' / customer['snapshot']).is_dir()


# --------------------------------------------------------------------------- download copy

def build_run(tmp, *, run_type='full', level=0, storage='local', encrypted=True):
    root = Path(tmp) / 'target'
    run_dir = root / 'runs' / '20261210T010000Z'
    run_dir.mkdir(parents=True)
    key = Path(tmp) / 'backup.key'
    key.write_bytes(b'k' * 40)
    os.chmod(key, 0o600)
    artifacts = []
    for name, body in ((UNIT, b'TARDATA'), ('mariadb-appdb.sql.zst', b'SQLDATA'),
                       ('mariadb-otherdb.sql.zst', b'OTHER'), (UNIT2, b'NODE')):
        stored = (b'ENC:' + body) if encrypted else body
        (run_dir / name).write_bytes(stored)
        item = {'name': name, 'status': 'ok', 'sha256': hashlib.sha256(stored).hexdigest(),
                'bytes': len(stored),
                'encryption': {'cipher': bh.ENCRYPTION_CIPHER} if encrypted else None}
        if name.startswith('site-'):
            item['level'] = level
        artifacts.append(item)
    payload = {'run_id': '11111111-1111-4111-8111-111111111111', 'type': run_type,
               'storage': storage, 'artifacts': artifacts,
               'encryption': {'enabled': encrypted, 'cipher': bh.ENCRYPTION_CIPHER,
                              'key_file': str(key)}}
    raw = json.dumps(payload).encode()
    (run_dir / 'manifest.json').write_bytes(raw)
    (run_dir / 'manifest.json.sha256').write_text(
        '%s  manifest.json\n' % hashlib.sha256(raw).hexdigest())
    return root, run_dir


def copy(tmp, root, **options):
    options.setdefault('run_id', '20261210T010000Z')
    options.setdefault('site_id', S1)
    return bh.site_artifact_copy(options, executor=bh.RecordingExecutor(),
                                 state=CustomerState(), root=root, spool=Path(tmp) / 'spool')


def test_site_artifact_copy_decrypts_own_files_and_database(tmp_path):
    root, _ = build_run(tmp_path)
    result = copy(tmp_path, root, part='files', artifact=UNIT)
    assert result['plaintext'] is True and result['name'] == UNIT
    assert Path(result['path']).read_bytes() == b'TARDATA'
    assert Path(result['path']).parent == tmp_path / 'spool'
    result = copy(tmp_path, root, part='db:appdb')
    assert Path(result['path']).read_bytes() == b'SQLDATA'
    leftovers = [entry.name for entry in (tmp_path / 'spool').iterdir()
                 if entry.name.startswith('.')]
    assert leftovers == []


def test_site_artifact_copy_plain_run(tmp_path):
    root, _ = build_run(tmp_path, encrypted=False)
    assert Path(copy(tmp_path, root, part='files')['path']).read_bytes() == b'TARDATA'


@pytest.mark.parametrize('options,code', [
    ({'part': 'db:otherdb'}, 'invalid_input'),           # another site's database
    ({'part': 'files', 'artifact': UNIT2}, 'invalid_input'),
    ({'part': 'files', 'site_id': '../x'}, 'invalid_input'),
    ({'part': 'sites.tar.zst'}, 'invalid_input'),
    ({'part': 'db:../../etc'}, 'invalid_input'),
    ({'part': 'files', 'run_id': 'latest'}, 'not_found'),
])
def test_site_artifact_copy_refuses_foreign_or_malformed_requests(tmp_path, options, code):
    root, _ = build_run(tmp_path)
    with pytest.raises(bh.BackupError) as error:
        copy(tmp_path, root, **options)
    assert error.value.code == code


def test_site_artifact_copy_refuses_incremental_files_but_not_dumps(tmp_path):
    root, _ = build_run(tmp_path, run_type='incremental', level=1)
    with pytest.raises(bh.BackupError) as error:
        copy(tmp_path, root, part='files')
    assert error.value.code == 'incremental_files'
    assert Path(copy(tmp_path, root, part='db:appdb')['path']).read_bytes() == b'SQLDATA'


def test_site_artifact_copy_reports_remote_only(tmp_path):
    root, run_dir = build_run(tmp_path, storage='remote')
    (run_dir / UNIT).unlink()
    (run_dir / bh.REMOTE_ONLY_MARK).write_text(json.dumps({'artifacts': [UNIT]}))
    with pytest.raises(bh.BackupError) as error:
        copy(tmp_path, root, part='files')
    assert error.value.code == 'remote_only'


def test_site_artifact_copy_checks_the_manifest_hash(tmp_path):
    root, run_dir = build_run(tmp_path)
    (run_dir / UNIT).write_bytes(b'ENC:tampered')
    with pytest.raises(bh.BackupError) as error:
        copy(tmp_path, root, part='files')
    assert error.value.code == 'verify_failed'


def test_site_artifact_copy_verb_is_registered_and_sudo_anchored():
    assert 'site-artifact-copy' in bh.VERBS
    sudoers = (ROOT / 'services' / 'control-api' / 'sudoers').read_text()
    assert 'cloudpanel-backup ^site-artifact-copy$' in sudoers


class GoneState(CustomerState):
    def __init__(self, live):
        super().__init__()
        self.live = live

    def sites(self):
        return [{'id': item, 'kind': 'php', 'domain': DOMAIN} for item in self.live]


def test_orphan_customer_runs_go_when_the_site_is_deleted(env):
    state = CustomerState()
    mine = take(env, at(1), state=state, trigger='customer', site_id=S1)['snapshot']
    gone = take(env, at(2), state=state, trigger='customer', site_id=S2)['snapshot']
    server = take(env, at(3), type='full')['snapshot']
    root = env['config'].root
    # An unknown/empty site list deletes nothing.
    assert bh.prune_orphan_customer_runs(root, GoneState([])) == []
    later = GoneState([S1])
    assert bh.prune_orphan_customer_runs(root, later) == [gone]
    assert later.pruned == [gone]
    runs = Path(root) / 'runs'
    assert (runs / mine).is_dir() and (runs / server).is_dir() and not (runs / gone).exists()


def test_scheduled_prune_never_counts_customer_runs(env, tmp_path):
    state = CustomerState()
    env['config'].retention = {'daily': 1, 'weekly': 0, 'monthly': 0, 'keep_last': 1, 'min_runs': 1}
    custom = take(env, at(0), state=state, trigger='customer', site_id=S1)['snapshot']
    take(env, at(1), type='full')
    take(env, at(2), type='full')
    assert (Path(env['config'].root) / 'runs' / custom).is_dir()
