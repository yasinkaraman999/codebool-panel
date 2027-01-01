"""Backups that stay restorable: offsite chains, retention per content, runs
that were killed, pulled runs and failed local runs (logic review A1-A8)."""
import datetime
import io
import json
import os
import shutil
import signal
import threading
import time
from pathlib import Path
from uuid import uuid4

import pytest

import backup_helper as bh
from database import connect
from test_backup_offsite import make_config, make_remote
from test_backup_rclone import FakeRclone

T0 = datetime.datetime(2026, 12, 7, 1, 0, tzinfo=datetime.timezone.utc)
FAR = datetime.datetime(2027, 6, 1, tzinfo=datetime.timezone.utc)
KEEP_ONE = {'daily': 0, 'weekly': 0, 'monthly': 0, 'keep_last': 1, 'min_runs': 1}


class State(bh.NullState):
    """In-memory run index: enough of PgState for retention and recovery."""

    def __init__(self):
        self.rows, self.failed, self.pruned = {}, [], []
        self.closed, self.corrupt = [], set()

    def runs(self):
        return [bh.RunInfo(snapshot) for snapshot in self.rows]

    def finish(self, run_id, *, snapshot, **_kwargs):
        self.rows[snapshot] = run_id

    def fail(self, run_id, code, detail=''):
        for snapshot, owner in list(self.rows.items()):
            if owner == run_id:
                del self.rows[snapshot]
                self.failed.append((run_id, snapshot, False))
                return
        self.failed.append((run_id, '', False))

    def failed_runs(self):
        return list(self.failed)

    def mark_pruned(self, snapshot):
        self.rows.pop(snapshot, None)
        self.pruned.append(snapshot)

    def close_interrupted(self, keep=None):
        self.closed.append(keep)
        return []

    def chain_corrupt(self, chain_id):
        return chain_id in self.corrupt


@pytest.fixture
def offsite(tmp_path):
    fake = FakeRclone()
    return {'tmp': tmp_path, 'fake': fake, 'config': make_config(tmp_path, fake),
            'remote': make_remote(tmp_path, fake), 'chain': tmp_path / 'chain-state',
            'state': State()}


def take(env, hours, **options):
    options = {'lock': str(env['tmp'] / 'backup.lock'), 'trigger': 'manual', **options}
    return bh.take_run(options, config=env['config'], executor=bh.RecordingExecutor(),
                       state=env['state'], now=T0 + datetime.timedelta(hours=hours),
                       target=env['remote'], state_dir=env['chain'])


def reasons(result):
    return [item.split(':', 1)[1] for item in result['warnings']
            if item.startswith('incremental_promoted_to_full:')]


def remote_dir(env, snapshot):
    return [key for key in env['fake'].objects if '/%s/' % snapshot in key]


# --------------------------------------------------------------------------- A1

def test_uploaded_chain_continues_while_it_is_complete_offsite(offsite):
    first = take(offsite, 0, type='full')
    second = take(offsite, 1, type='incremental')
    third = take(offsite, 2, type='incremental')
    assert [first['status'], second['status'], third['status']] == ['succeeded'] * 3
    assert second['type'] == third['type'] == 'incremental'
    assert bh.load_chain_state(offsite['chain'])['offsite'] is True


def test_local_only_run_makes_the_next_upload_a_full(offsite):
    take(offsite, 0, type='full')
    local = take(offsite, 1, type='incremental', storage='local')
    assert local['type'] == 'incremental'
    third = take(offsite, 2, type='incremental')
    assert third['type'] == 'full' and reasons(third) == ['offsite_incomplete']
    fourth = take(offsite, 3, type='incremental')
    assert fourth['type'] == 'incremental' and fourth['parent_run'] == third['snapshot']


def test_local_only_runs_may_keep_using_a_chain_that_is_not_offsite(offsite):
    take(offsite, 0, type='full', storage='local')
    assert take(offsite, 1, type='incremental', storage='local')['type'] == 'incremental'


def test_failed_upload_makes_the_next_upload_a_full(offsite):
    take(offsite, 0, type='full')
    offsite['fake'].fail_matches, offsite['fake'].fail_times = 'manifest.json', 99
    partial = take(offsite, 1, type='incremental')
    assert partial['status'] == 'partial' and partial['type'] == 'incremental'
    offsite['fake'].fail_times = 0
    third = take(offsite, 2, type='incremental')
    assert third['type'] == 'full' and reasons(third) == ['offsite_incomplete']


def test_legacy_chain_state_is_judged_by_the_offsite_copy(offsite):
    first = take(offsite, 0, type='full')
    path = offsite['chain'] / 'chains.json'

    def legacy():
        data = json.loads(path.read_text())
        data.pop('offsite')
        path.write_text(json.dumps(data))

    legacy()
    healthy = take(offsite, 1, type='incremental')
    assert healthy['type'] == 'incremental' and not reasons(healthy)
    legacy()
    # Offsite retention or a manual delete removed the full.
    for key in remote_dir(offsite, first['snapshot']):
        del offsite['fake'].objects[key]
    promoted = take(offsite, 2, type='incremental')
    assert promoted['type'] == 'full' and reasons(promoted) == ['offsite_incomplete']


def test_damaged_offsite_artifact_is_not_accepted_as_a_link(offsite):
    first = take(offsite, 0, type='full')
    key = next(key for key in remote_dir(offsite, first['snapshot']) if 'site-demophp' in key)
    offsite['fake'].objects[key] = b'short'
    assert reasons(take(offsite, 1, type='incremental')) == ['offsite_incomplete']


def test_chain_with_a_corrupt_run_is_not_extended(offsite):
    first = take(offsite, 0, type='full')
    offsite['state'].corrupt.add(first['snapshot'])
    second = take(offsite, 1, type='incremental')
    assert second['type'] == 'full' and reasons(second) == ['chain_corrupt']


# --------------------------------------------------------------------------- A2

def day(number):
    return bh.stamp(T0 + datetime.timedelta(days=number))


def file_and_database_runs():
    files = frozenset(('config', 'mail', 'sites', 'databases'))
    only_db = frozenset(('databases',))
    return ([bh.RunInfo(day(0), kinds=files),
             bh.RunInfo(day(1), kinds=files, chain_id=day(0), backup_type='incremental',
                        parent_run=day(0))]
            + [bh.RunInfo(day(2 + index), kinds=only_db) for index in range(4)])


@pytest.mark.parametrize('max_full', [None, 1, 2])
def test_database_only_runs_never_push_out_the_file_chain(max_full):
    pruned, _ = bh.select_prune_chains(file_and_database_runs(), KEEP_ONE, max_full=max_full, now=FAR)
    assert not {day(0), day(1)} & set(pruned)
    assert day(2) in pruned and day(5) not in pruned


def test_size_cap_keeps_the_newest_file_chain(tmp_path):
    runs = file_and_database_runs()
    for info in runs:
        folder = tmp_path / 'runs' / info.snapshot
        folder.mkdir(parents=True)
        (folder / 'x').write_bytes(b'x' * 100)
    assert bh.select_size_cap(runs, [], 1, tmp_path) == [day(2), day(3), day(4)]


def test_remote_prune_keeps_the_file_chain(offsite):
    config = offsite['config']
    config.keep_remote = dict(KEEP_ONE)
    config.retention = dict(KEEP_ONE)
    full = take(offsite, 0, type='full')
    only_config = {'config': True, 'mail': False, 'sites': False, 'databases': False}
    for index in range(3):
        take(offsite, 48 + index, content=only_config)
    pruned = bh.prune_remote(offsite['remote'], KEEP_ONE, now=FAR, max_full=1, root=config.root)
    assert full['snapshot'] not in pruned and remote_dir(offsite, full['snapshot'])
    assert (Path(config.root) / 'runs' / full['snapshot']).is_dir()


def test_docker_volumes_alone_do_not_count_as_site_files():
    item = {'name': 'docker-volumes.tar.zst', 'status': 'ok'}
    assert bh.manifest_kinds({'artifacts': [item]}) == frozenset()
    assert bh.manifest_kinds({}) is None


# --------------------------------------------------------------------------- A3

def test_run_closes_rows_left_by_a_killed_process(offsite):
    result = take(offsite, 0, run_id=str(uuid4()))
    assert offsite['state'].closed == [result['run_id']]


def test_sweep_closes_a_stale_row_but_not_a_live_one(tmp_path, monkeypatch):
    lock = tmp_path / 'backup.lock'
    monkeypatch.setenv('CLOUDPANEL_BACKUP_LOCK', str(lock))
    state = State()
    bh.recover_interrupted(state)
    assert state.closed == [] and not lock.exists()  # nothing running: no lock taken
    state.has_running = lambda: True
    with bh.FileLock(lock):
        assert bh.recover_interrupted(state) == []
    assert state.closed == []
    bh.recover_interrupted(state)
    assert state.closed == [None]


def test_sigterm_closes_the_run_and_removes_the_staging_directory(offsite, monkeypatch, capsys):
    state = offsite['state']

    class Slow(bh.RecordingExecutor):
        def pipeline(self, *args, **kwargs):
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(5)
            raise AssertionError('SIGTERM was ignored')

    original = bh.take_run
    monkeypatch.setattr(bh, 'take_run', lambda options: original(
        {'lock': str(offsite['tmp'] / 'backup.lock'), 'trigger': 'manual'},
        config=offsite['config'], executor=Slow(), state=state, now=T0,
        target=offsite['remote'], state_dir=offsite['chain']))
    before = signal.getsignal(signal.SIGTERM)
    assert threading.current_thread() is threading.main_thread()
    assert bh.main(['run'], stdin=io.StringIO('{}')) == bh.EXIT_FAILED
    assert json.loads(capsys.readouterr().out)['error_code'] == 'interrupted'
    assert len(state.failed) == 1
    assert not list((Path(offsite['config'].root) / 'runs').iterdir())
    assert signal.getsignal(signal.SIGTERM) == before


# --------------------------------------------------------------------------- A5

class PullState(State):
    def __init__(self):
        super().__init__()
        self.adopted = []

    def import_remote_run(self, manifest, snapshot, *, actor_id=None, verified=True):
        self.adopted.append((snapshot, verified))
        return {'run_id': manifest['run_id'], 'snapshot': snapshot, 'existing': True}


def pull(env, snapshot, state):
    return bh.remote_pull({'snapshot': snapshot}, config=env['config'],
                          executor=bh.RecordingExecutor(), state=state, target=env['remote'])


def test_pull_of_an_incremental_brings_its_chain(offsite):
    runs = [take(offsite, 0, type='full'), take(offsite, 1, type='incremental'),
            take(offsite, 2, type='incremental')]
    shutil.rmtree(Path(offsite['config'].root) / 'runs')
    (Path(offsite['config'].root) / 'runs').mkdir()
    state = PullState()
    result = pull(offsite, runs[2]['snapshot'], state)
    assert result['status'] == 'pulled' and 'chain_error' not in result
    assert state.adopted == [(run['snapshot'], True) for run in runs]
    checked = bh.verify_run(Path(offsite['config'].root) / 'runs' / runs[2]['snapshot'],
                            executor=bh.RecordingExecutor())
    assert checked['status'] == 'ok', checked


def test_pull_with_a_hole_in_the_chain_is_not_called_verified(offsite):
    first = take(offsite, 0, type='full')
    second = take(offsite, 1, type='incremental')
    shutil.rmtree(first['path'])
    for key in remote_dir(offsite, first['snapshot']):
        del offsite['fake'].objects[key]
    state = PullState()
    result = pull(offsite, second['snapshot'], state)
    assert result['status'] == 'pulled' and first['snapshot'] in result['chain_error']
    assert state.adopted == [(second['snapshot'], False)]


def test_pull_clears_the_remote_only_mark(offsite):
    run = take(offsite, 0, type='full', storage='remote')
    assert (Path(run['path']) / bh.REMOTE_ONLY_MARK).is_file()
    assert pull(offsite, run['snapshot'], PullState())['status'] == 'pulled'
    assert not (Path(run['path']) / bh.REMOTE_ONLY_MARK).exists()


# --------------------------------------------------------------------------- A7

def prune(env, now=FAR):
    return bh.prune_runs({}, config=env['config'], state=env['state'], target=env['remote'], now=now)


def test_failed_upload_is_pruned_only_after_a_newer_full_is_offsite(offsite):
    config = offsite['config']
    config.retention, config.prune_remote = dict(KEEP_ONE), False
    offsite['fake'].fail_matches, offsite['fake'].fail_times = 'manifest.json', 99
    partial = take(offsite, 0, type='full')
    newer = take(offsite, 1, type='full')
    assert partial['status'] == newer['status'] == 'partial'
    assert prune(offsite)['pruned'] == []
    assert Path(partial['path']).is_dir()
    offsite['fake'].fail_times = 0
    good = take(offsite, 2, type='full')
    assert good['status'] == 'succeeded'
    assert good['pruned'] == [newer['snapshot'], partial['snapshot']]  # in-line prune
    assert not Path(partial['path']).exists() and Path(good['path']).is_dir()


def test_run_whose_offsite_copy_was_pruned_first_is_pruned_locally(offsite):
    config = offsite['config']
    config.prune_remote = False
    old = take(offsite, 0, type='full')
    new = take(offsite, 1, type='full')
    config.retention = dict(KEEP_ONE)
    for key in remote_dir(offsite, old['snapshot']):
        del offsite['fake'].objects[key]
    # The newer full has no offsite copy either: keep the old one.
    saved = {key: offsite['fake'].objects.pop(key) for key in remote_dir(offsite, new['snapshot'])}
    assert prune(offsite)['skipped'] == [old['snapshot']]
    offsite['fake'].objects.update(saved)
    assert prune(offsite)['pruned'] == [old['snapshot']]


def test_failed_link_that_a_kept_incremental_needs_stays(offsite):
    config = offsite['config']
    config.retention, config.prune_remote = dict(KEEP_ONE), False
    first = take(offsite, 0, type='full', storage='local')
    second = take(offsite, 1, type='incremental', storage='local')
    state = offsite['state']
    state.fail(first['run_id'], 'verify_failed')
    assert prune(offsite)['pruned'] == []
    assert Path(first['path']).is_dir() and Path(second['path']).is_dir()


def test_failed_runs_take_no_slot_from_healthy_ones_and_unknown_dirs_stay(offsite):
    config = offsite['config']
    config.prune_remote = False
    good = take(offsite, 0, type='full', storage='local')
    bad = take(offsite, 1, type='full', storage='local')
    offsite['state'].fail(bad['run_id'], 'verify_failed')
    unknown = take(offsite, 2, type='full', storage='local')
    del offsite['state'].rows[unknown['snapshot']]
    config.retention = dict(KEEP_ONE)
    assert prune(offsite)['pruned'] == []
    assert all(Path(run['path']).is_dir() for run in (good, bad, unknown))


def test_full_disk_applies_retention_before_giving_up(offsite, monkeypatch):
    config = offsite['config']
    config.retention, config.prune_remote = {**KEEP_ONE, 'keep_last': 2, 'min_runs': 2}, False
    runs = [take(offsite, hour, type='full') for hour in range(2)]
    config.retention = dict(KEEP_ONE)
    root = Path(config.root) / 'runs'

    def guard(*_args):
        if len(list(root.iterdir())) > 1:
            raise bh.BackupError('insufficient_space', 'full')

    monkeypatch.setattr(bh, '_disk_guard', guard)
    result = take(offsite, 24 * 30, type='full')
    assert result['status'] == 'succeeded', result
    assert not Path(runs[0]['path']).exists()
    monkeypatch.setattr(bh, '_disk_guard', lambda *_args: (_ for _ in ()).throw(
        bh.BackupError('insufficient_space', 'full')))
    assert take(offsite, 24 * 30 + 1)['error_code'] == 'insufficient_space'


# --------------------------------------------------------------------------- SQL (server only)

@pytest.fixture
def pg_state(pg_dsn, monkeypatch):
    if shutil.which('psql') is None:
        pytest.skip('psql client required')
    monkeypatch.setattr(bh.PgState, '_prefix', lambda self: [])
    return bh.PgState(bh.SystemExecutor(), database=pg_dsn), pg_dsn


def add_row(dsn, status, snapshot=None, **columns):
    run_id = str(uuid4())
    data = {'id': run_id, 'status': status, 'trigger': 'manual', 'snapshot': snapshot, **columns}
    with connect(dsn) as db:
        db.execute('INSERT INTO backup_runs(%s) VALUES(%s)' % (
            ','.join(data), ','.join(['%s'] * len(data))), tuple(data.values()))
    return run_id


def row(dsn, run_id):
    with connect(dsn) as db:
        return db.execute('SELECT * FROM backup_runs WHERE id=%s', (run_id,)).fetchone()


def test_pg_close_interrupted_frees_the_active_slot(pg_state):
    state, dsn = pg_state
    stale = add_row(dsn, 'running')
    with connect(dsn) as db:
        db.execute("INSERT INTO jobs(id,operation,status) VALUES(%s,'backup-run','running')", (stale,))
    assert state.has_running()
    assert state.close_interrupted(keep=stale) == []
    assert state.close_interrupted() == [stale]
    assert row(dsn, stale)['status'] == 'failed' and row(dsn, stale)['error_code'] == 'interrupted'
    with connect(dsn) as db:
        assert db.execute('SELECT status FROM jobs WHERE id=%s', (stale,)).fetchone()['status'] == 'failed'
    queued = add_row(dsn, 'queued')
    assert not state.has_running() and state.close_interrupted() == []
    assert state.claim(None, 'schedule')[0] == queued


def test_pg_pull_makes_a_pruned_run_restorable(pg_state):
    state, dsn = pg_state
    run_id = add_row(dsn, 'pruned', day(1), pruned_at=T0, storage='remote', verify_detail='x')
    manifest = {'run_id': run_id, 'type': 'incremental', 'chain_id': day(0), 'parent_run': day(0),
                'started_at': '2026-12-01T00:00:00Z', 'finished_at': '2026-12-01T00:01:00Z',
                'content': {'sites': True}, 'artifacts': [
                    {'name': 'configs.tar.zst', 'kind': 'tar', 'source': 'x', 'status': 'ok',
                     'bytes': 5, 'sha256': 'a' * 64}]}
    assert state.import_remote_run(manifest, day(1))['existing'] is True
    data = row(dsn, run_id)
    assert data['status'] == 'verified' and data['pruned_at'] is None and data['verified_at']
    assert data['storage'] == 'both' and data['backup_type'] == 'incremental'
    assert data['chain_id'] == data['parent_snapshot'] == day(0)
    fresh = dict(manifest, run_id=str(uuid4()))
    assert state.import_remote_run(fresh, day(2), verified=False)['existing'] is False
    data = row(dsn, fresh['run_id'])
    assert data['status'] == 'succeeded' and data['verified_at'] is None
    assert data['content'] == {'sites': True}


def test_pg_failed_link_reopens_verified_dependents(pg_state):
    state, dsn = pg_state
    full, other = add_row(dsn, 'verified', day(0), chain_id=day(0)), add_row(
        dsn, 'verified', day(9), chain_id=day(9))
    child = add_row(dsn, 'verified', day(1), chain_id=day(0), verified_at=T0)
    assert state.chain_corrupt(day(0)) is False
    state.mark_verified(full, 'sha256 mismatch', True)
    assert row(dsn, full)['status'] == 'failed' and state.chain_corrupt(day(0)) is True
    assert row(dsn, child)['status'] == 'succeeded' and row(dsn, child)['verified_at'] is None
    assert row(dsn, other)['status'] == 'verified'
    assert (full, day(0), False) in state.failed_runs()
    state.mark_pruned(day(0))
    assert row(dsn, full)['status'] == 'failed' and row(dsn, full)['pruned_at'] is not None
