"""Backup manager engine: per-site/mail units, GNU incremental chains,
chain-aware restore/verify/prune/delete, schedule and timer drop-in.

The take_run tests use RecordingExecutor (no GNU tar on the CI/macOS host);
the restore tests extract real GNU tar 1.35 `--listed-incremental` archives
from tests/fixtures/gnu-incremental (built in a Debian container):

  level 0: index.php a.txt b.txt old/o.txt keep/k.txt storage/s.txt
  level 1: b.txt deleted, c.txt added, old/ renamed to new/, a.txt changed
  level 2: keep/k.txt deleted, sub/d.txt added, s.txt changed, c.txt deleted
"""
import datetime
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))

import backup_helper as bh  # noqa: E402

FIXTURES = ROOT / 'tests' / 'fixtures' / 'gnu-incremental'
S1 = 'aaaaaaaa-1111-4111-8111-111111111111'
USER = 'ksaaaaaaaa1111411181'
DOMAIN = 'one.example.test'
UNIT = 'site-%s.tar.zst' % USER
ROOTS = ['home/%s/htdocs/%s' % (USER, DOMAIN), 'home/%s/storage' % USER]
needs_zstd = pytest.mark.skipif(shutil.which('zstd') is None, reason='zstd binary required')

T0 = datetime.datetime(2026, 12, 7, 1, 0, tzinfo=datetime.timezone.utc)   # Monday


def at(hours):
    return T0 + datetime.timedelta(hours=hours)


# --------------------------------------------------------------------------- fixtures

def write_config(tmp, *, schedule=None, settings=None, artifacts=None, target=None):
    tmp = Path(tmp)
    payload = {
        'schema': 1, 'root': str(tmp / 'target'), 'source_root': str(tmp / 'src'),
        'target': target or {'name': 'local', 'root': str(tmp / 'target')},
        'retention': {'daily': 7, 'weekly': 4, 'monthly': 3, 'keep_last': 2, 'min_runs': 2},
        'guards': {'min_free_bytes': 0, 'min_free_pct': 0},
        'artifacts': artifacts if artifacts is not None else {
            'sites': True, 'docker_volumes': False, 'secrets': False, 'api_code': False,
            'control_db': False, 'mariadb': False, 'sqlite': False, 'pdns': False,
            'configs': True, 'mail': True},
        'exclude': [], 'alerts': {'stale_hours': 26},
    }
    if schedule is not None:
        payload['schedule'] = schedule
    if settings is not None:
        payload['settings'] = settings
    (tmp / 'target' / 'runs').mkdir(parents=True, exist_ok=True)
    path = tmp / 'backup.json'
    path.write_text(json.dumps(payload))
    os.chmod(path, 0o600)
    return path


def write_source(tmp):
    src = Path(tmp) / 'src'
    files = {
        'etc/nginx/nginx.conf': 'worker_processes 1;\n',
        'home/%s/htdocs/%s/index.php' % (USER, DOMAIN): '<?php\n',
        'home/%s/htdocs/%s/app.log' % (USER, DOMAIN): 'log\n',
        'home/%s/storage/s.txt' % USER: 's\n',
        'opt/cloudpanel-sites/app/compose.yml': 'services: {}\n',
        'var/vmail/example.test/info/Maildir/cur/1.eml': 'Subject: hi\n',
    }
    for name, content in files.items():
        path = src / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return src


@pytest.fixture
def env(tmp_path):
    config_path = write_config(tmp_path)
    write_source(tmp_path)
    return {'tmp': tmp_path, 'config': bh.load_config(str(config_path)),
            'config_path': config_path, 'state': tmp_path / 'chain-state'}


def take(env, when, executor=None, **options):
    options.setdefault('trigger', 'manual')
    options['lock'] = str(env['tmp'] / 'backup.lock')
    executor = executor or bh.RecordingExecutor()
    result = bh.take_run(options, config=env['config'], executor=executor,
                         state=bh.NullState(), now=when, state_dir=env['state'])
    return result, executor


def manifest(result):
    return json.loads((Path(result['path']) / 'manifest.json').read_text())


def artifact(result, name):
    return next(item for item in manifest(result)['artifacts'] if item['name'] == name)


# --------------------------------------------------------------------------- units

def test_units_are_per_site_and_per_mail_domain(env):
    names = sorted(bh.site_units(env['config']))
    assert names == ['site-app.tar.zst', UNIT]
    assert bh.site_units(env['config'])[UNIT]['paths'] == [
        'home/%s/htdocs' % USER, 'home/%s/storage' % USER]
    mail = bh.mail_units(env['config'])
    assert list(mail) == ['mail-example.test.tar.zst']
    assert mail['mail-example.test.tar.zst']['paths'] == ['var/vmail/example.test']


def test_unit_names_never_follow_symlinks_and_hash_long_names(env):
    src = Path(env['config'].source_root)
    (src / 'home' / 'kslinked0000000000aa').symlink_to(src / 'home' / USER)
    assert not any('kslinked' in name for name in bh.site_units(env['config']))
    long = 'a' * 60 + '.example.test'
    (src / 'var' / 'vmail' / long).mkdir(parents=True)
    name = bh.mail_unit_artifact(long)
    assert name.startswith('mail-h') and bh.ARTIFACT_RE.match(name)
    assert name in bh.mail_units(env['config'])


def test_site_unit_artifact_matches_discovery():
    assert bh.site_unit_artifact({'id': S1, 'kind': 'php', 'domain': DOMAIN}) == UNIT
    node = 'bbbbbbbb-2222-4222-8222-222222222222'
    assert bh.site_unit_artifact({'id': node, 'kind': 'dotnet'}) == 'site-ks%s.tar.zst' % node.replace('-', '')[:18]
    assert bh.site_unit_artifact({'id': 'php-demo'}) == 'site-demophp.tar.zst'


# --------------------------------------------------------------------------- chains

def test_full_then_incremental_then_incremental_chain(env):
    first, executor = take(env, at(0), type='full')
    assert first['status'] == 'succeeded', first
    assert first['type'] == 'full' and first['level'] == 0 and first['parent_run'] is None
    data = manifest(first)
    assert data['backup_generation'] == 2 and data['chain_id'] == first['snapshot']
    unit = artifact(first, UNIT)
    assert unit['level'] == 0 and unit['chain_id'] == first['snapshot'] and unit['content'] == 'sites'
    assert artifact(first, 'mail-example.test.tar.zst')['content'] == 'mail'
    assert artifact(first, 'configs.tar.zst')['content'] == 'config'
    assert 'sites.tar.zst' not in [item['name'] for item in data['artifacts']]
    tar_calls = [call for call in executor.calls if call[0] == 'pipeline' and call[1][0] == bh.TAR]
    unit_call = next(call for call in tar_calls if 'home/%s/htdocs' % USER in call[1])
    assert '--format=gnu' in unit_call[1] and '--no-check-device' in unit_call[1]
    assert any(str(arg).startswith('--listed-incremental=') for arg in unit_call[1])
    snar = env['state'] / 'snar' / ('site-%s.snar' % USER)
    assert snar.is_file() and stat.S_IMODE(snar.stat().st_mode) == 0o600
    chain = bh.load_chain_state(env['state'])
    assert chain['chain_id'] == first['snapshot'] and chain['level'] == 0

    second, _ = take(env, at(1), type='incremental')
    assert second['status'] == 'succeeded', second
    assert second['type'] == 'incremental' and second['level'] == 1
    assert second['chain_id'] == first['snapshot'] and second['parent_run'] == first['snapshot']
    unit = artifact(second, UNIT)
    assert unit['level'] == 1 and unit['prev_run'] == first['snapshot']
    assert unit['base_run'] == first['snapshot']
    assert snar.read_bytes() == b'fake-snar\nfake-snar\n'

    third, _ = take(env, at(2), type='incremental')
    assert third['level'] == 2 and third['parent_run'] == second['snapshot']
    assert artifact(third, UNIT)['level'] == 2
    assert bh.load_chain_state(env['state'])['last_run'] == third['snapshot']
    # Databases/configs are always full: no level on them.
    assert 'level' not in artifact(third, 'configs.tar.zst')


def test_incremental_without_chain_is_promoted_to_full(env):
    result, _ = take(env, at(0), type='incremental')
    assert result['status'] == 'succeeded'
    assert result['type'] == 'full' and result['requested_type'] == 'incremental'
    assert any(item.startswith('incremental_promoted_to_full:no_chain') for item in result['warnings'])


def test_missing_snar_falls_back_to_level0_inside_incremental(env):
    first, _ = take(env, at(0), type='full')
    (env['state'] / 'snar' / ('site-%s.snar' % USER)).unlink()
    second, _ = take(env, at(1), type='incremental')
    assert second['type'] == 'incremental'
    unit = artifact(second, UNIT)
    assert unit['level'] == 0 and unit['fallback'] == 'snar_missing'
    assert unit['base_run'] == second['snapshot'] and unit['prev_run'] is None
    assert {'artifact': UNIT, 'reason': 'snar_missing'} in second['fallbacks']
    assert any('snar_missing' in item for item in second['warnings'])
    # The other unit continues its chain.
    assert artifact(second, 'site-app.tar.zst')['level'] == 1
    third, _ = take(env, at(2), type='incremental')
    unit = artifact(third, UNIT)
    assert unit['level'] == 1 and unit['base_run'] == second['snapshot']
    assert unit['chain_id'] == first['snapshot']


def test_new_site_after_full_is_level0_new_unit(env):
    take(env, at(0), type='full')
    new = Path(env['config'].source_root) / 'opt' / 'cloudpanel-sites' / 'fresh' / 'index.html'
    new.parent.mkdir(parents=True)
    new.write_text('x')
    second, _ = take(env, at(1), type='incremental')
    unit = artifact(second, 'site-fresh.tar.zst')
    assert unit['level'] == 0 and unit['fallback'] == 'new_unit'
    assert not any('new_unit' in item for item in second['warnings'])


def test_missing_base_run_or_changed_excludes_promote_to_full(env):
    first, _ = take(env, at(0), type='full')
    shutil.rmtree(first['path'])
    second, _ = take(env, at(1), type='incremental')
    assert second['type'] == 'full'
    assert any('base_missing' in item for item in second['warnings'])
    third, _ = take(env, at(2), type='incremental', exclude_patterns=['*.tmp'])
    assert third['type'] == 'full'
    assert any('excludes_changed' in item for item in third['warnings'])


def test_run_without_files_content_is_standalone_and_keeps_chain(env):
    first, _ = take(env, at(0), type='full')
    before = bh.load_chain_state(env['state'])
    only_config, _ = take(env, at(1), type='incremental',
                          content={'config': True, 'mail': False, 'sites': False, 'databases': True})
    assert only_config['type'] == 'full'
    names = [item['name'] for item in manifest(only_config)['artifacts']]
    assert not any(name.startswith(('site-', 'mail-')) for name in names)
    assert bh.load_chain_state(env['state']) == before
    after, _ = take(env, at(2), type='incremental')
    assert after['type'] == 'incremental' and after['parent_run'] == first['snapshot']


def test_scheduled_incremental_takes_weekly_full(env, tmp_path):
    config_path = write_config(tmp_path, schedule={'time': '04:00', 'incremental': True,
                                                   'full_every': 'weekly'})
    env['config'] = bh.load_config(str(config_path))
    first, _ = take(env, at(0), trigger='schedule')
    assert first['type'] == 'full' and first['requested_type'] == 'incremental'
    second, _ = take(env, at(24), trigger='schedule')
    assert second['type'] == 'incremental'
    next_week, _ = take(env, at(24 * 7), trigger='schedule')
    assert next_week['type'] == 'full'


def test_disabled_schedule_skips_timer_runs(env, tmp_path):
    config_path = write_config(tmp_path, schedule={'enabled': False})
    env['config'] = bh.load_config(str(config_path))
    result, executor = take(env, at(0), trigger='schedule')
    assert result == {'status': 'skipped', 'reason': 'schedule_disabled'}
    assert not executor.calls


def test_manual_options_comment_excludes_and_compression(env, tmp_path):
    config_path = write_config(tmp_path, settings={'compression': 'max'})
    env['config'] = bh.load_config(str(config_path))
    result, executor = take(env, at(0), comment='Güncelleme öncesi', exclude_logs=True,
                            exclude_patterns=['*/cache/*'])
    data = manifest(result)
    assert data['comment'] == 'Güncelleme öncesi'
    assert data['exclude_logs'] is True and data['exclude_patterns'] == ['*/cache/*']
    assert data['compression'] == 'zstd-19'
    unit_call = next(call for call in executor.calls if call[0] == 'pipeline'
                     and 'home/%s/htdocs' % USER in call[1])
    assert '--exclude=*.log' in unit_call[1] and '--exclude=*/cache/*' in unit_call[1]
    assert unit_call[2][1] == '-19'
    tree = [entry['path'] for entry in data['trees'][UNIT]['files']]
    assert not any(path.endswith('app.log') for path in tree)
    assert any(path.endswith('index.php') for path in tree)


def test_remote_storage_needs_remote_target(env):
    result, _ = take(env, at(0), storage='remote')
    assert result['status'] == 'failed' and result['error_code'] == 'config_invalid'


def test_unknown_run_options_are_rejected():
    with pytest.raises(bh.BackupError):
        bh.validate_run_options({'type': 'differential'})
    with pytest.raises(bh.BackupError):
        bh.validate_run_options({'colour': 'red'})
    with pytest.raises(bh.BackupError):
        bh.validate_run_options({'comment': 'x' * 201})
    with pytest.raises(bh.BackupError):
        bh.validate_run_options({'content': {'config': False, 'mail': False,
                                             'sites': False, 'databases': False}})


# --------------------------------------------------------------------------- excludes

@pytest.mark.parametrize('pattern', ['-rf', '/etc/passwd', 'a/../b', 'x\\y', 'a\x00b', ''])
def test_exclude_patterns_reject_unsafe_values(pattern):
    with pytest.raises(bh.BackupError):
        bh.validate_exclude_patterns([pattern])


def test_exclude_patterns_are_capped_and_deduplicated():
    assert bh.validate_exclude_patterns(['*.tmp', ' *.tmp ', 'cache/*']) == ['*.tmp', 'cache/*']
    with pytest.raises(bh.BackupError):
        bh.validate_exclude_patterns(['p%d' % index for index in range(51)])


def test_glob_excluded_matches_gnu_tar_semantics():
    assert bh.glob_excluded('home/u/htdocs/x/app.log', ['*.log'])
    assert bh.glob_excluded('home/u/htdocs/x/logs/a.txt', ['*/logs/*'])
    assert bh.glob_excluded('home/u/htdocs/x/cache/a/b.php', ['cache'])
    assert not bh.glob_excluded('home/u/htdocs/x/catalog.php', ['cache'])


# --------------------------------------------------------------------------- GNU archives

@needs_zstd
def test_gnu_tarinfo_strips_incremental_header_prefix():
    proc = bh.SystemExecutor().open_stream([bh.ZSTD, '-dc', str(FIXTURES / 'site-l1.tar.zst')])
    with tarfile.open(fileobj=proc.stdout, mode='r|', tarinfo=bh.GnuTarInfo) as stream:
        names = [member.name for member in stream]
    proc.wait()
    assert names and all(name.startswith('home/') for name in names)


@needs_zstd
@pytest.mark.parametrize('entry', ['frombuf', '_frombuf'])
def test_gnu_tarinfo_strips_prefix_on_both_header_entry_points(entry):
    # Ubuntu 24.04's patched 3.12.3 reads headers via _frombuf only; the
    # prefix must be stripped whichever entry point the interpreter uses.
    if not hasattr(bh.GnuTarInfo, entry):
        pytest.skip('interpreter has no %s' % entry)
    raw = subprocess.run([bh.ZSTD, '-dc', str(FIXTURES / 'site-l1.tar.zst')],
                         capture_output=True, check=True).stdout
    info = getattr(bh.GnuTarInfo, entry)(raw[:512], 'utf-8', 'surrogateescape')
    assert info.name.startswith('home/'), info.name


def test_parse_dumpdir_reads_presence_and_renames():
    data = b'Ya.txt\0Nindex.php\0Dnew\0Rhome/u/old\0Thome/u/new\0Xtmp\0\0'
    present, renames = bh.parse_dumpdir(data)
    assert present == {'a.txt', 'index.php', 'new'}
    assert renames == [('home/u/old', 'home/u/new')]


def tree_of(base):
    out = {}
    for path in sorted(Path(base).rglob('*')):
        relative = str(path.relative_to(base))
        out[relative] = path.read_text().strip() if path.is_file() else '/'
    return out


EXPECTED_L2 = {
    'htdocs/%s' % DOMAIN: '/',
    'htdocs/%s/a.txt' % DOMAIN: 'a2',
    'htdocs/%s/index.php' % DOMAIN: '<?php',
    'htdocs/%s/keep' % DOMAIN: '/',
    'htdocs/%s/new' % DOMAIN: '/',
    'htdocs/%s/new/o.txt' % DOMAIN: 'o',
    'htdocs/%s/sub' % DOMAIN: '/',
    'htdocs/%s/sub/d.txt' % DOMAIN: 'd',
    'storage': '/',
    'storage/s.txt': 's2',
}


@needs_zstd
def test_chain_extract_applies_deletions_and_renames_in_order(tmp_path):
    archives = [FIXTURES / name for name in ('site-l0.tar.zst', 'site-l1.tar.zst', 'site-l2.tar.zst')]
    stats = bh.extract_chain_members(archives, ROOTS, tmp_path / 'out', executor=bh.SystemExecutor())
    assert stats['archives'] == 3
    tree = tree_of(tmp_path / 'out' / 'home' / USER)
    tree.pop('htdocs', None)
    assert tree == EXPECTED_L2


@needs_zstd
def test_chain_extract_level1_only_state(tmp_path):
    archives = [FIXTURES / 'site-l0.tar.zst', FIXTURES / 'site-l1.tar.zst']
    bh.extract_chain_members(archives, ROOTS, tmp_path / 'out', executor=bh.SystemExecutor())
    site = tmp_path / 'out' / 'home' / USER / 'htdocs' / DOMAIN
    assert sorted(path.name for path in site.iterdir()) == ['a.txt', 'c.txt', 'index.php', 'keep', 'new']
    assert (site / 'new' / 'o.txt').read_text().strip() == 'o'


@needs_zstd
def test_chain_extract_single_renamed_path(tmp_path):
    archives = [FIXTURES / name for name in ('site-l0.tar.zst', 'site-l1.tar.zst', 'site-l2.tar.zst')]
    bh.extract_chain_members(archives, ROOTS, tmp_path / 'out', path='new/o.txt',
                             executor=bh.SystemExecutor())
    files = [str(path.relative_to(tmp_path / 'out')) for path in (tmp_path / 'out').rglob('*')
             if path.is_file()]
    assert files == ['home/%s/htdocs/%s/new/o.txt' % (USER, DOMAIN)]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_manifest(run_dir, payload):
    run_dir.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, sort_keys=True).encode()
    (run_dir / 'manifest.json').write_bytes(raw)
    (run_dir / 'manifest.json.sha256').write_text(
        '%s  manifest.json\n' % hashlib.sha256(raw).hexdigest())


SNAPS = ['20261207T010000Z', '20261207T020000Z', '20261207T030000Z']


def build_chain(tmp, levels=3):
    root = Path(tmp) / 'target'
    for level in range(levels):
        snapshot = SNAPS[level]
        run_dir = root / 'runs' / snapshot
        run_dir.mkdir(parents=True)
        source = FIXTURES / ('site-l%d.tar.zst' % level)
        shutil.copyfile(source, run_dir / UNIT)
        item = {'name': UNIT, 'kind': 'tar', 'status': 'ok', 'bytes': source.stat().st_size,
                'sha256': sha(source), 'compression': 'zstd-3', 'encryption': None,
                'content': 'sites', 'unit': USER, 'level': level, 'chain_id': SNAPS[0],
                'base_run': SNAPS[0], 'prev_run': SNAPS[level - 1] if level else None}
        write_manifest(run_dir, {
            'schema': 1, 'run_id': 'run-%d' % level, 'complete': True, 'backup_generation': 2,
            'type': 'incremental' if level else 'full', 'chain_id': SNAPS[0],
            'parent_run': SNAPS[level - 1] if level else None, 'level': level,
            'artifacts': [item], 'totals': {'bytes': item['bytes']},
            'trees': {UNIT: {'files': [{'path': ROOTS[0], 'dir': True}], 'truncated': False}}})
    return root


class SiteState:
    def __init__(self):
        self.jobs = {}
        self.site_row = {'id': S1, 'kind': 'php', 'domain': DOMAIN}

    def site(self, site_id):
        if site_id != S1:
            raise bh.BackupError('not_found', 'site not found')
        return dict(self.site_row)

    def sites(self):
        return [dict(self.site_row)]

    def site_databases(self, site_id):
        return []

    def site_databases_map(self):
        return {}

    def snapshot_for(self, run_id):
        return ''

    def update_job(self, job_id, payload, status=None):
        self.jobs[job_id] = (dict(payload), status)

    def database_owner(self, name):
        return None

    def subscription_sites(self, subscription_id):
        return [dict(self.site_row)]

    def subscription_check(self, *args):
        return None


def test_chain_links_are_ordered_full_first(tmp_path):
    root = build_chain(tmp_path)
    run_dir = root / 'runs' / SNAPS[2]
    links = bh.chain_links(root, run_dir, bh.read_manifest(run_dir), UNIT)
    assert [Path(link[0]).name for link in links] == SNAPS
    assert [link[2]['level'] for link in links] == [0, 1, 2]


def test_chain_links_fail_closed_when_a_link_is_missing(tmp_path):
    root = build_chain(tmp_path)
    shutil.rmtree(root / 'runs' / SNAPS[1])
    run_dir = root / 'runs' / SNAPS[2]
    with pytest.raises(bh.BackupError) as error:
        bh.chain_links(root, run_dir, bh.read_manifest(run_dir), UNIT)
    assert error.value.code == 'verify_failed'


@needs_zstd
def test_verify_reports_chain_completeness(tmp_path):
    root = build_chain(tmp_path)
    ok = bh.verify_run(root / 'runs' / SNAPS[2], executor=bh.SystemExecutor())
    assert ok['status'] == 'ok', ok
    assert ok['chain'] == {'complete': True, 'incremental_artifacts': 1, 'errors': []}
    shutil.rmtree(root / 'runs' / SNAPS[0])
    broken = bh.verify_run(root / 'runs' / SNAPS[2], executor=bh.SystemExecutor())
    assert broken['status'] == 'failed' and not broken['chain']['complete']


@needs_zstd
def test_incremental_on_a_corrupt_earlier_archive_is_not_verified(tmp_path):
    root = build_chain(tmp_path)
    archive = root / 'runs' / SNAPS[0] / UNIT
    data = bytearray(archive.read_bytes())
    data[len(data) // 2] ^= 0xFF
    archive.write_bytes(bytes(data))
    result = bh.verify_run(root / 'runs' / SNAPS[2], executor=bh.SystemExecutor())
    assert result['status'] == 'failed'
    assert result['errors'] == ['chain: %s of run %s: sha256 mismatch' % (UNIT, SNAPS[0])]
    # An archive kept only offsite is not an error; a lost one is.
    archive.unlink()
    assert 'missing' in bh.verify_run(root / 'runs' / SNAPS[1], executor=bh.SystemExecutor())['errors'][0]
    (archive.parent / bh.REMOTE_ONLY_MARK).write_text(json.dumps({'artifacts': [UNIT]}))
    assert bh.verify_run(root / 'runs' / SNAPS[1], executor=bh.SystemExecutor())['status'] == 'ok'


@needs_zstd
def test_restore_site_replays_full_and_incrementals(tmp_path, monkeypatch):
    root = build_chain(tmp_path)
    jail = tmp_path / 'jail'
    site_dir = jail / 'home' / USER / 'htdocs' / DOMAIN
    site_dir.mkdir(parents=True)
    (site_dir / 'b.txt').write_text('stale')
    (jail / 'home' / USER / 'storage').mkdir(parents=True)
    monkeypatch.setattr(bh, '_site_health', lambda *args, **kwargs: {'ok': True, 'checks': [], 'warnings': []})
    monkeypatch.setattr(bh, '_restore_quota_guard', lambda *args, **kwargs: None)
    state = SiteState()
    result = bh.restore_site(
        {'site_id': S1, 'snapshot': SNAPS[2], 'files': True, 'db': False, 'confirm': DOMAIN},
        executor=bh.SystemExecutor(), state=state, jail=jail, root=root,
        spool=tmp_path / 'spool', safety_root=tmp_path / 'safety')
    assert result['status'] == 'restored', result
    assert result['files']['archives'] == 3 and result['files']['artifact'] == UNIT
    tree = tree_of(jail / 'home' / USER)
    tree.pop('htdocs', None)
    assert tree == EXPECTED_L2


@needs_zstd
def test_restore_site_refuses_broken_chain(tmp_path, monkeypatch):
    root = build_chain(tmp_path)
    shutil.rmtree(root / 'runs' / SNAPS[1])
    result = bh.restore_site(
        {'site_id': S1, 'snapshot': SNAPS[2], 'files': True, 'db': False, 'confirm': DOMAIN},
        executor=bh.SystemExecutor(), state=SiteState(), jail=tmp_path / 'jail', root=root,
        spool=tmp_path / 'spool', safety_root=tmp_path / 'safety')
    assert result['status'] == 'failed' and result['error'] == 'verify_failed'


@needs_zstd
def test_restore_mail_replaces_domain_maildir(tmp_path):
    root = Path(tmp_path) / 'target'
    work = tmp_path / 'work'
    maildir = work / 'var' / 'vmail' / 'example.test' / 'info' / 'Maildir' / 'cur'
    maildir.mkdir(parents=True)
    (maildir / '1.eml').write_text('from backup')
    tar_path = tmp_path / 'mail.tar'
    with tarfile.open(tar_path, 'w', format=tarfile.GNU_FORMAT) as stream:
        stream.add(work / 'var', arcname='var')
    archive = tmp_path / 'mail.tar.zst'
    os.system('zstd -q -f -o %s %s' % (archive, tar_path))
    name = 'mail-example.test.tar.zst'
    run_dir = root / 'runs' / SNAPS[0]
    run_dir.mkdir(parents=True)
    shutil.copyfile(archive, run_dir / name)
    write_manifest(run_dir, {'schema': 1, 'run_id': 'r', 'complete': True, 'artifacts': [{
        'name': name, 'kind': 'tar', 'status': 'ok', 'bytes': archive.stat().st_size,
        'sha256': sha(archive), 'encryption': None, 'content': 'mail', 'unit': 'example.test',
        'level': 0, 'chain_id': SNAPS[0], 'base_run': SNAPS[0], 'prev_run': None}]})
    jail = tmp_path / 'jail'
    live = jail / 'var' / 'vmail' / 'example.test' / 'info' / 'Maildir' / 'cur'
    live.mkdir(parents=True)
    (live / '2.eml').write_text('arrived later')
    result = bh.restore_mail({'domain': 'example.test', 'confirm': 'example.test',
                              'snapshot': SNAPS[0]},
                             executor=bh.SystemExecutor(), state=SiteState(), jail=jail, root=root,
                             spool=tmp_path / 'spool', safety_root=tmp_path / 'safety')
    assert result['status'] == 'restored', result
    assert sorted(path.name for path in live.iterdir()) == ['1.eml']
    assert any((tmp_path / 'safety' / 'mail' / 'example.test').iterdir())
    wrong = bh.restore_mail({'domain': 'example.test', 'confirm': 'other.test', 'snapshot': SNAPS[0]},
                            executor=bh.SystemExecutor(), state=SiteState(), jail=jail, root=root)
    assert wrong['status'] == 'failed' and wrong['error'] == 'invalid_input'


def test_restore_run_validates_scope_and_confirmation(tmp_path):
    root = build_chain(tmp_path, levels=1)
    state = SiteState()
    bad = bh.restore_run({'scope': 'galaxy', 'snapshot': SNAPS[0], 'confirm': 'x'},
                         state=state, root=root)
    assert bad['status'] == 'failed' and bad['error'] == 'invalid_input'
    wrong = bh.restore_run({'scope': 'all', 'snapshot': SNAPS[0], 'confirm': 'nope'},
                           state=state, root=root)
    assert wrong['status'] == 'failed' and 'backup id' in wrong['detail']
    nothing = bh.restore_run({'scope': 'mail', 'target': 'example.test', 'confirm': 'example.test',
                              'snapshot': SNAPS[0]}, state=state, root=root,
                             spool=tmp_path / 'spool', safety_root=tmp_path / 'safety')
    assert nothing['status'] == 'failed'


def test_restore_run_all_dispatches_per_site_and_mail(tmp_path, monkeypatch):
    root = build_chain(tmp_path, levels=1)
    calls = []
    monkeypatch.setattr(bh, 'restore_site', lambda job, **kw: calls.append(('site', job)) or {'status': 'restored'})
    monkeypatch.setattr(bh, 'restore_mail', lambda job, **kw: calls.append(('mail', job)) or {'status': 'restored'})
    state = SiteState()
    result = bh.restore_run({'scope': 'all', 'snapshot': SNAPS[0], 'confirm': SNAPS[0]},
                            state=state, root=root)
    assert result['status'] == 'restored', result
    assert calls == [('site', {'snapshot': SNAPS[0], 'site_id': S1, 'files': True, 'db': False,
                               'confirm': DOMAIN})]


# --------------------------------------------------------------------------- back-compat

def legacy_run(root, snapshot):
    run_dir = Path(root) / 'runs' / snapshot
    write_manifest(run_dir, {'schema': 1, 'run_id': 'legacy', 'complete': True,
                             'artifacts': [{'name': 'sites.tar.zst', 'kind': 'tar', 'status': 'ok',
                                            'bytes': 1, 'sha256': 'a' * 64}],
                             'totals': {'bytes': 1},
                             'trees': {'sites.tar.zst': {'files': [], 'truncated': False}}})
    return run_dir


def test_old_format_run_is_a_full_chain_of_one(tmp_path):
    root = tmp_path / 'target'
    run_dir = legacy_run(root, SNAPS[0])
    meta = bh.manifest_meta(run_dir)
    assert meta['type'] == 'full' and meta['chain_id'] == SNAPS[0] and meta['parent_run'] is None
    listing = bh.list_runs(root)
    assert listing['runs'][0]['type'] == 'full' and listing['runs'][0]['storage'] == 'local'
    manifest_data = bh.read_manifest(run_dir)
    assert bh.site_files_artifact(manifest_data, {'id': S1, 'kind': 'php', 'domain': DOMAIN}) == 'sites.tar.zst'
    assert bh.chain_links(root, run_dir, manifest_data, 'sites.tar.zst')[0][0] == run_dir
    assert bh.verify_chain(run_dir, manifest_data)['complete'] is True
    assert bh.manifest_has_sites_tree(manifest_data)


def test_manifest_has_sites_tree_accepts_per_site_trees():
    assert bh.manifest_has_sites_tree({'trees': {UNIT: {'files': []}}})
    assert not bh.manifest_has_sites_tree({'trees': {'configs.tar.zst': {'files': []}}})


# --------------------------------------------------------------------------- prune / delete

def info(snapshot, chain=None, kind='full', parent=None, **extra):
    return bh.RunInfo(snapshot, chain_id=chain or snapshot, backup_type=kind, parent_run=parent, **extra)


def stamp_days(days, hours=0):
    return bh.stamp(datetime.datetime(2026, 11, 1, 1, tzinfo=datetime.timezone.utc)
                    + datetime.timedelta(days=days, hours=hours))


def chain_runs():
    """Three chains: (A full + 2 incr), (B full + 1 incr), (C full + 1 incr)."""
    a, b, c = stamp_days(0), stamp_days(7), stamp_days(14)
    return [info(a), info(stamp_days(1), a, 'incremental', a), info(stamp_days(2), a, 'incremental', stamp_days(1)),
            info(b), info(stamp_days(8), b, 'incremental', b),
            info(c), info(stamp_days(15), c, 'incremental', c)]


def test_max_full_prunes_whole_chains_only():
    runs = chain_runs()
    now = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
    pruned, _ = bh.select_prune_chains(runs, {'keep_last': 1, 'min_runs': 1}, max_full=2, now=now)
    assert pruned == [stamp_days(2), stamp_days(1), stamp_days(0)]


def test_gfs_prune_never_orphans_an_incremental():
    runs = chain_runs()
    now = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
    pruned, _ = bh.select_prune_chains(runs, {'daily': 1, 'weekly': 0, 'monthly': 0,
                                              'keep_last': 1, 'min_runs': 1}, now=now)
    kept = {run.snapshot for run in runs} - set(pruned)
    for run in runs:
        if run.snapshot in kept and run.parent_run:
            assert run.parent_run in kept and run.chain_id in kept


def test_pinned_member_keeps_its_chain_prefix():
    runs = chain_runs()
    runs[2].pinned = True
    now = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
    pruned, _ = bh.select_prune_chains(runs, {'keep_last': 1, 'min_runs': 1}, max_full=1, now=now)
    assert not {stamp_days(0), stamp_days(1), stamp_days(2)} & set(pruned)


def test_chain_dependents():
    runs = chain_runs()
    assert bh.chain_dependents(runs, [stamp_days(1)]) == {stamp_days(2)}
    assert bh.chain_dependents(runs, [stamp_days(2)]) == set()
    assert bh.chain_dependents(runs, [stamp_days(0)]) == {stamp_days(1), stamp_days(2)}


class DeleteState(bh.NullState):
    def __init__(self):
        self.deleted = []

    def mark_deleted(self, snapshot):
        self.deleted.append(snapshot)


def test_delete_refuses_dependents_then_deletes_them(env):
    full, _ = take(env, at(0), type='full')
    incr, _ = take(env, at(1), type='incremental')
    state = DeleteState()
    refused = bh.delete_runs({'snapshots': [full['snapshot']]}, config=env['config'],
                             state=state, state_dir=env['state'])
    assert refused['error'] == 'has_dependents' and refused['dependents'] == [incr['snapshot']]
    assert Path(full['path']).is_dir()
    tail = bh.delete_runs({'snapshots': [incr['snapshot']]}, config=env['config'],
                          state=state, state_dir=env['state'])
    assert tail['status'] == 'ok' and tail['deleted'] == [incr['snapshot']]
    # The chain head is now the last run: the next incremental starts over.
    assert bh.load_chain_state(env['state']) == {}
    again, _ = take(env, at(2), type='incremental')
    assert again['type'] == 'full'
    both = bh.delete_runs({'snapshots': [full['snapshot']], 'include_dependents': True},
                          config=env['config'], state=state, state_dir=env['state'])
    assert both['status'] == 'ok' and both['deleted'] == [full['snapshot']]


def test_delete_validates_input(env):
    with pytest.raises(bh.BackupError):
        bh.delete_runs({'snapshots': []}, config=env['config'], state=DeleteState())
    with pytest.raises(bh.BackupError):
        bh.delete_runs({'snapshots': ['../etc']}, config=env['config'], state=DeleteState())
    with pytest.raises(bh.BackupError) as error:
        bh.delete_runs({'snapshots': [SNAPS[0]]}, config=env['config'], state=DeleteState())
    assert error.value.code == 'not_found'


def test_local_prune_is_chain_aware(env, tmp_path):
    config_path = write_config(tmp_path, schedule={'max_full_backups': 1})
    env['config'] = bh.load_config(str(config_path))
    first, _ = take(env, at(0), type='full')
    take(env, at(1), type='incremental')
    third, _ = take(env, at(2), type='full')
    later = datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)
    # keep_last=2 protects the newest two runs; the old chain's incremental is
    # one of them, so its whole chain (full included) must stay.
    kept = bh.prune_runs({}, config=env['config'], state=bh.NullState(), now=later)
    assert kept['pruned'] == []
    # The next run prunes in-line: the old chain goes as a unit.
    fourth, _ = take(env, at(3), type='incremental')
    assert fourth['type'] == 'incremental'
    assert sorted(fourth['pruned']) == sorted([first['snapshot'], bh.stamp(at(1))])
    assert sorted(path.name for path in (Path(env['config'].root) / 'runs').iterdir()) == [
        third['snapshot'], fourth['snapshot']]


# --------------------------------------------------------------------------- schedule

def test_legacy_schedule_keeps_meaning():
    schedule = bh.normalize_schedule({'daily_at': '03:40', 'timezone': 'UTC'})
    assert schedule['time'] == '03:40' and schedule['timezone'] == 'UTC'
    assert schedule['frequency'] == 'daily' and schedule['incremental'] is False
    assert bh.oncalendar(schedule) == '*-*-* 03:40:00 UTC'


def test_default_schedule_is_istanbul():
    schedule = bh.normalize_schedule({})
    assert schedule['timezone'] == 'Europe/Istanbul' and schedule['enabled'] is True


@pytest.mark.parametrize('value', [
    {'time': '25:00'}, {'time': '3:40'}, {'frequency': 'hourly'}, {'monthday': 29},
    {'weekday': 0}, {'full_every': 'daily'}, {'storage': 'ftp'}, {'max_full_backups': 0},
    {'colour': 'red'}, {'enabled': 'yes'}, {'exclude_patterns': ['../x']},
    {'timezone': 'Mars/Base'}, {'content': {'config': False, 'mail': False, 'sites': False, 'databases': False}},
])
def test_schedule_validation_rejects(value):
    with pytest.raises(bh.BackupError) as error:
        bh.normalize_schedule(value)
    assert error.value.code == 'config_invalid'


def test_oncalendar_expressions():
    base = {'time': '02:15', 'timezone': 'Europe/Istanbul', 'weekday': 3, 'monthday': 9}
    assert bh.oncalendar(dict(base, frequency='daily')) == '*-*-* 02:15:00 Europe/Istanbul'
    assert bh.oncalendar(dict(base, frequency='weekly')) == 'Wed *-*-* 02:15:00 Europe/Istanbul'
    assert bh.oncalendar(dict(base, frequency='monthly')) == '*-*-09 02:15:00 Europe/Istanbul'
    dropin = bh.timer_dropin(dict(base, frequency='weekly'))
    assert '[Timer]\nOnCalendar=\nOnCalendar=Wed *-*-* 02:15:00 Europe/Istanbul\n' in dropin


def test_apply_schedule_writes_dropin_and_reloads(env, tmp_path):
    dropin = tmp_path / 'timer.d' / 'schedule.conf'
    executor = bh.RecordingExecutor()
    result = bh.apply_schedule(env['config'], executor=executor, dropin=dropin)
    assert result['changed'] is True
    assert dropin.read_text().endswith('OnCalendar=*-*-* 03:40:00 Europe/Istanbul\n')
    assert stat.S_IMODE(dropin.stat().st_mode) == 0o644
    assert [call[1][1:] for call in executor.calls] == [
        ('daemon-reload',), ('try-restart', 'cloudpanel-backup.timer')]
    again = bh.apply_schedule(env['config'], executor=executor, dropin=dropin)
    assert again['changed'] is False and len(executor.calls) == 2


def test_config_set_validates_writes_and_applies(env, tmp_path):
    dropin = tmp_path / 'schedule.conf'
    executor = bh.RecordingExecutor()
    result = bh.config_set({'schedule': {'frequency': 'monthly', 'monthday': 5, 'time': '01:30',
                                         'incremental': True, 'max_full_backups': 3},
                            'settings': {'compression': 'normal', 'low_priority': True,
                                         'min_free_mb': 4096}},
                           config_path=str(env['config_path']), executor=executor, dropin=dropin)
    assert result['schedule']['frequency'] == 'monthly' and result['schedule']['max_full_backups'] == 3
    assert result['settings'] == {'compression': 'normal', 'low_priority': True,
                                  'keep_local_on_remote_failure': True, 'min_free_mb': 4096}
    assert result['oncalendar'] == '*-*-05 01:30:00 Europe/Istanbul'
    assert 'OnCalendar=*-*-05 01:30:00 Europe/Istanbul' in dropin.read_text()
    raw = json.loads(Path(env['config_path']).read_text())
    assert raw['guards']['min_free_bytes'] == 4096 * 1024 * 1024
    assert stat.S_IMODE(Path(env['config_path']).stat().st_mode) == 0o600
    reloaded = bh.load_config(str(env['config_path']))
    assert reloaded.zstd_level() == ['-9'] and reloaded.settings['low_priority'] is True


@pytest.mark.parametrize('payload', [
    {}, {'colour': 1}, {'schedule': {'colour': 1}}, {'settings': {'compression': 'zip'}},
    {'schedule': {'storage': 'remote'}}, {'settings': {'min_free_mb': -1}},
])
def test_config_set_rejects_invalid(env, tmp_path, payload):
    with pytest.raises(bh.BackupError) as error:
        bh.config_set(payload, config_path=str(env['config_path']),
                      executor=bh.RecordingExecutor(), dropin=tmp_path / 'x.conf')
    assert error.value.code == 'invalid_input'


def test_config_view_has_no_secret_paths(env):
    view = bh.config_view(env['config'])
    text = json.dumps(view)
    assert 'encrypt_key' not in text and 'backup-keys' not in text
    assert view['settings']['compression'] == 'fast' and view['remote_configured'] is False


def test_new_verbs_are_registered():
    for verb in ('config-get', 'config-set', 'schedule-apply', 'delete-runs', 'restore-run'):
        assert verb in bh.VERBS


# --------------------------------------------------------------------------- per-storage retention (Saklama)

def test_policy_max_full_prefers_storage_value_over_legacy_schedule():
    assert bh.policy_max_full({'max_full': 2}, {'max_full_backups': 5}) == 2
    assert bh.policy_max_full({}, {'max_full_backups': 5}) == 5
    assert bh.policy_max_full({}, {'max_full_backups': None}) is None


@pytest.mark.parametrize('policy', [{'max_full': 0}, {'max_full': 101}, {'hourly': 1},
                                    {'min_runs': 3, 'keep_last': 2}])
def test_retention_validation_rejects(policy):
    with pytest.raises(bh.BackupError):
        bh.validate_retention(policy, 'retention')


def test_config_set_retention_writes_both_storages_and_cap(env, tmp_path):
    dropin = tmp_path / 'schedule.conf'
    bh.config_set({'schedule': {'max_full_backups': 6}}, config_path=str(env['config_path']),
                  executor=bh.RecordingExecutor(), dropin=dropin)
    result = bh.config_set({'retention': {
        'local': {'mode': 'count', 'max_full': 2, 'daily': 7, 'weekly': 4, 'monthly': 3},
        'remote': {'mode': 'gfs', 'daily': 14, 'weekly': 8, 'monthly': 12},
        'max_local_gb': 5}}, config_path=str(env['config_path']),
        executor=bh.RecordingExecutor(), dropin=dropin)
    raw = json.loads(Path(env['config_path']).read_text())
    assert raw['retention']['max_full'] == 2
    assert raw['keep_remote'] == {'keep_last': 2, 'min_runs': 2, 'daily': 14, 'weekly': 8, 'monthly': 12}
    assert raw['guards']['max_local_bytes'] == 5 * 1024 ** 3
    # The old single value is replaced by the per-storage counts.
    assert raw['schedule']['max_full_backups'] is None
    view = result['retention']
    assert view['local'] == {'daily': 7, 'weekly': 4, 'monthly': 3, 'max_full': 2, 'mode': 'count'}
    assert view['remote']['mode'] == 'gfs' and view['remote']['daily'] == 14
    assert view['max_local_gb'] == 5 and 'disk' in view
    # Clearing the cap removes it.
    bh.config_set({'retention': {'local': {'mode': 'gfs'}, 'remote': {'mode': 'gfs'},
                                 'max_local_gb': None}},
                  config_path=str(env['config_path']), executor=bh.RecordingExecutor(), dropin=dropin)
    assert 'max_local_bytes' not in json.loads(Path(env['config_path']).read_text())['guards']


@pytest.mark.parametrize('value', [
    {'local': {'mode': 'count'}, 'remote': {'mode': 'gfs'}},
    {'local': {'mode': 'weird'}, 'remote': {'mode': 'gfs'}},
    {'local': {'mode': 'gfs'}},
    {'local': {'mode': 'gfs'}, 'remote': {'mode': 'gfs'}, 'max_local_gb': -1},
    {'local': {'mode': 'gfs', 'extra': 1}, 'remote': {'mode': 'gfs'}},
])
def test_config_set_retention_rejects(env, tmp_path, value):
    with pytest.raises(bh.BackupError) as error:
        bh.config_set({'retention': value}, config_path=str(env['config_path']),
                      executor=bh.RecordingExecutor(), dropin=tmp_path / 'x.conf')
    assert error.value.code == 'invalid_input'


def _run_dir(root, snapshot, size):
    path = Path(root) / 'runs' / snapshot
    path.mkdir(parents=True)
    (path / 'data.bin').write_bytes(b'x' * size)
    return path


def test_size_cap_drops_oldest_chains_but_keeps_newest_and_pinned(tmp_path):
    snaps = ['20261201T000000Z', '20261202T000000Z', '20261203T000000Z', '20261204T000000Z']
    for snap in snaps:
        _run_dir(tmp_path, snap, 1000)
    infos = [bh.RunInfo(snap) for snap in snaps]
    infos[1].pinned = True
    # 4000 bytes, cap 1500: drop oldest unpinned chains until it fits, never the newest.
    extra = bh.select_size_cap(infos, [], 1500, tmp_path)
    assert extra == [snaps[0], snaps[2]]
    # Runs already pruned by count/GFS are not counted again.
    assert bh.select_size_cap(infos, [snaps[0], snaps[2]], 2500, tmp_path) == []
    # Even an impossible cap keeps the newest chain.
    assert snaps[3] not in bh.select_size_cap(infos, [], 1, tmp_path)
    assert bh.local_usage_bytes(tmp_path) == 4000


def test_size_cap_removes_whole_chain(tmp_path):
    snaps = ['20261201T000000Z', '20261202T000000Z', '20261203T000000Z']
    for snap in snaps:
        _run_dir(tmp_path, snap, 1000)
    infos = [bh.RunInfo(snaps[0], chain_id='a'), bh.RunInfo(snaps[1], chain_id='a', backup_type='incremental'),
             bh.RunInfo(snaps[2], chain_id='b')]
    assert bh.select_size_cap(infos, [], 1500, tmp_path) == [snaps[0], snaps[1]]
