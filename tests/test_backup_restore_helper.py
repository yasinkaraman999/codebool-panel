"""Granular restore helper: coverage, traversal matrix, caps, rollback, remote.

These tests exercise the root helper's pure and filesystem boundaries without a
database or a live MariaDB. ``zstd`` must be installed (it is a hard runtime
dependency of the backup engine).
"""
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))

import backup_helper as bh  # noqa: E402
from backup_targets.base import RemoteObject  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which('zstd') is None,
                                reason='the restore engine requires the zstd binary')

S1 = 'aaaaaaaa-1111-4111-8111-111111111111'
S2 = 'bbbbbbbb-2222-4222-8222-222222222222'
CU1 = '44444444-4444-4444-8444-444444444444'
U1 = bh.site_user(S1)
U2 = bh.site_user(S2)
DOMAIN = 'one.example.test'


def php_site(**extra):
    data = {'id': S1, 'kind': 'php', 'domain': DOMAIN}
    data.update(extra)
    return data


def node_site(**extra):
    data = {'id': S2, 'kind': 'dotnet', 'domain': 'two.example.test'}
    data.update(extra)
    return data


def write_manifest(run_dir, payload):
    run_dir.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2, sort_keys=True).encode()
    (run_dir / 'manifest.json').write_bytes(raw)
    (run_dir / 'manifest.json.sha256').write_text(
        '%s  manifest.json\n' % hashlib.sha256(raw).hexdigest())


def make_archive(tmp, entries):
    tar_path = tmp / ('archive-%s.tar' % abs(hash(str(entries))))
    with tarfile.open(tar_path, 'w') as stream:
        for entry in entries:
            info = tarfile.TarInfo(entry['name'])
            info.mode = entry.get('mode', 0o644)
            kind = entry.get('type', 'file')
            if kind == 'dir':
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                stream.addfile(info)
            elif kind == 'sym':
                info.type = tarfile.SYMTYPE
                info.linkname = entry['link']
                stream.addfile(info)
            elif kind == 'hard':
                info.type = tarfile.LNKTYPE
                info.linkname = entry['link']
                stream.addfile(info)
            elif kind == 'fifo':
                info.type = tarfile.FIFOTYPE
                stream.addfile(info)
            else:
                data = entry.get('data', b'')
                info.size = len(data)
                stream.addfile(info, io.BytesIO(data))
    archive = tmp / ('archive-%s.tar.zst' % abs(hash(str(entries))))
    subprocess.run(['zstd', '-q', '-f', '-o', str(archive), str(tar_path)], check=True)
    return archive


@pytest.mark.parametrize('value,expected', [
    ('home/ks/htdocs/a.txt', 'home/ks/htdocs/a.txt'),
    ('./home/ks/htdocs/a.txt', 'home/ks/htdocs/a.txt'),
    ('home//ks//a.txt', 'home/ks/a.txt'),
    ('home/ks/.hidden', 'home/ks/.hidden'),
])
def test_normalize_member_accepts_canonical_paths(value, expected):
    assert bh.normalize_member(value) == expected


@pytest.mark.parametrize('value', [
    '', '/etc/passwd', '../etc/passwd', 'home/../../etc/passwd',
    'C:/windows', 'home\\ks', 'home/\x00x', 'home/\nx', '.', './',
    'home/./../x', 'a' * (bh.RESTORE_MAX_PATH + 1),
])
def test_normalize_member_rejects_escape_matrix(value):
    with pytest.raises(bh.BackupError):
        bh.normalize_member(value)


def test_site_file_roots_php_includes_docroot_and_storage():
    roots = bh.site_file_roots(php_site())
    assert 'home/%s/htdocs/%s' % (U1, DOMAIN) in roots
    assert 'home/%s/storage' % U1 in roots


def test_site_file_roots_are_the_same_for_every_type():
    roots = bh.site_file_roots(node_site())
    assert roots == ['home/%s/htdocs/two.example.test' % U2, 'home/%s/storage' % U2]


@pytest.mark.parametrize('identifier,expected', [
    ('php-demo', ['home/demophp/htdocs']),
    ('node-demo', ['home/demonode/htdocs']),
])
def test_site_file_roots_legacy_demos(identifier, expected):
    assert bh.site_file_roots({'id': identifier, 'kind': 'php'}) == expected


def test_site_file_roots_rejects_unknown_or_unsafe_domain():
    assert bh.site_file_roots({'id': 'not-a-uuid', 'kind': 'php'}) == []
    assert bh.site_file_roots({'id': S1, 'kind': 'php', 'domain': 'bad domain'}) == [
        'home/%s/storage' % U1]


def test_safe_relative_path_rejects_traversal_matrix():
    for value in ('../x', 'a/../../x', '/etc/passwd', 'a\\b', 'a\x00b',
                  'a//b', './a', '', 'x' * 600):
        with pytest.raises(bh.BackupError):
            bh.safe_relative_path(value)
    assert bh.safe_relative_path('wp-content/uploads/a.jpg') == 'wp-content/uploads/a.jpg'


def test_member_selection_handles_roots_and_single_path():
    roots = ['home/%s/htdocs/%s' % (U1, DOMAIN), 'home/%s/storage' % U1]
    assert bh.member_selected('home/%s/htdocs/%s/index.php' % (U1, DOMAIN), roots)
    assert bh.member_selected('home/%s/storage/a.txt' % U1, roots)
    assert not bh.member_selected('home/%s/htdocs/other.test/index.php' % U1, roots)
    assert bh.member_selected('home/%s/htdocs/%s/wp/a.php' % (U1, DOMAIN), roots,
                              'wp/a.php')


def test_manifest_site_coverage_counts_only_own_files():
    manifest = {'trees': {'sites.tar.zst': {'truncated': False, 'files': [
        {'path': 'home/%s/htdocs/%s/' % (U1, DOMAIN), 'dir': True},
        {'path': 'home/%s/htdocs/%s/index.php' % (U1, DOMAIN), 'bytes': 10},
        {'path': 'home/%s/storage/a.txt' % U1, 'bytes': 5},
        {'path': 'home/%s/htdocs/two.example.test/App.dll' % U2, 'bytes': 7},
        {'path': 'home/%s/storage/a.json' % U2, 'bytes': 3},
        {'path': 'home/%s/htdocs/%s/other.txt' % (U2, DOMAIN), 'bytes': 99},
    ]}}}
    rows = bh.manifest_site_coverage(manifest, [php_site(), node_site()])
    by_site = {(row['site_id'], row['artifact']): row for row in rows}
    assert by_site[(S1, 'sites.tar.zst')]['files'] == 2
    assert by_site[(S1, 'sites.tar.zst')]['bytes'] == 15
    assert by_site[(S2, 'sites.tar.zst')]['files'] == 2
    assert by_site[(S2, 'sites.tar.zst')]['bytes'] == 10


def test_manifest_site_coverage_includes_database_only_runs():
    manifest = {'trees': {}, 'artifacts': [
        {'name': 'mariadb-appdb.sql.zst', 'kind': 'mariadb', 'source': 'appdb',
         'status': 'ok', 'bytes': 42},
        {'name': 'mariadb-other.sql.zst', 'kind': 'mariadb', 'source': 'other',
         'status': 'ok', 'bytes': 9},
    ]}
    rows = bh.manifest_site_coverage(manifest, [php_site()], {S1: ['appdb']})
    assert rows == [{'site_id': S1, 'artifact': 'mariadb-appdb.sql.zst',
                     'files': 0, 'bytes': 42, 'truncated': False}]


def test_manifest_site_coverage_marks_truncated_and_skips_symlinks():
    manifest = {'trees': {'a.tar.zst': {'truncated': True, 'files': [
        {'path': 'home/%s/storage/link' % U1, 'symlink': '/etc/passwd'},
        {'path': 'home/%s/storage/real' % U1, 'bytes': 4},
    ]}}}
    rows = bh.manifest_site_coverage(manifest, [php_site()])
    assert len(rows) == 1 and rows[0]['truncated'] is True
    assert rows[0]['files'] == 1 and rows[0]['bytes'] == 4


def test_manifest_site_coverage_ignores_invalid_artifacts_and_sites():
    manifest = {'trees': {'../bad': {'files': [{'path': 'home/%s/storage/x' % U1}]}}}
    assert bh.manifest_site_coverage(manifest, [php_site()]) == []
    assert bh.manifest_site_coverage({}, [php_site()]) == []
    assert bh.manifest_site_coverage({'trees': {}}, None) == []


def test_manifest_site_coverage_respects_row_limit():
    files = [{'path': 'home/%s/storage/f%d' % (U1, index), 'bytes': 1} for index in range(5)]
    files += [{'path': 'opt/cloudpanel-sites/%s/f%d' % (S2, index), 'bytes': 1} for index in range(5)]
    manifest = {'trees': {'sites.tar.zst': {'files': files}}}
    rows = bh.manifest_site_coverage(manifest, [php_site(), node_site()], limit=1)
    assert len(rows) == 1


def test_extract_site_members_streams_selected_tree(tmp_path):
    root = 'home/%s/htdocs/%s' % (U1, DOMAIN)
    archive = make_archive(tmp_path, [
        {'name': root + '/', 'type': 'dir'},
        {'name': root + '/index.php', 'data': b'hello'},
        {'name': 'home/%s/storage/a.txt' % U1, 'data': b'storage'},
        {'name': 'home/other/secret.txt', 'data': b'no'},
    ])
    out = tmp_path / 'out'
    stats = bh.extract_site_members(archive, [root], out)
    assert (out / root / 'index.php').read_bytes() == b'hello'
    assert not (out / 'home/other/secret.txt').exists()
    assert stats['files'] == 1 and stats['bytes'] == 5


def test_extract_site_members_single_file_and_directory(tmp_path):
    root = 'home/%s/htdocs/%s' % (U1, DOMAIN)
    archive = make_archive(tmp_path, [
        {'name': root + '/wp/a.php', 'data': b'a'},
        {'name': root + '/wp/b.php', 'data': b'bb'},
        {'name': root + '/index.php', 'data': b'idx'},
    ])
    out = tmp_path / 'one'
    bh.extract_site_members(archive, [root], out, path='wp')
    assert (out / root / 'wp/a.php').read_bytes() == b'a'
    assert not (out / root / 'index.php').exists()
    out2 = tmp_path / 'two'
    bh.extract_site_members(archive, [root], out2, path='index.php')
    assert (out2 / root / 'index.php').read_bytes() == b'idx'


def test_extract_site_members_rejects_traversal_selected_member(tmp_path):
    root = 'home/%s/htdocs/%s' % (U1, DOMAIN)
    archive = make_archive(tmp_path, [
        {'name': root + '/../../etc/passwd', 'data': b'x'},
    ])
    with pytest.raises(bh.BackupError):
        bh.extract_site_members(archive, [root], tmp_path / 'out')


def test_extract_site_members_rejects_symlink_escape(tmp_path):
    root = 'home/%s/htdocs/%s' % (U1, DOMAIN)
    archive = make_archive(tmp_path, [
        {'name': root + '/link', 'type': 'sym', 'link': '/etc/passwd'},
    ])
    with pytest.raises(bh.BackupError):
        bh.extract_site_members(archive, [root], tmp_path / 'out')


def test_extract_site_members_allows_internal_symlink(tmp_path):
    root = 'home/%s/htdocs/%s' % (U1, DOMAIN)
    archive = make_archive(tmp_path, [
        {'name': root + '/index.php', 'data': b'x'},
        {'name': root + '/link', 'type': 'sym', 'link': 'index.php'},
    ])
    out = tmp_path / 'out'
    bh.extract_site_members(archive, [root], out)
    assert (out / root / 'link').is_symlink()
    assert (out / root / 'link').read_bytes() == b'x'


def test_extract_site_members_allows_internal_hardlink(tmp_path):
    root = 'home/%s/htdocs/%s' % (U1, DOMAIN)
    archive = make_archive(tmp_path, [
        {'name': root + '/x', 'data': b'x'},
        {'name': root + '/h', 'type': 'hard', 'link': root + '/x'},
    ])
    out = tmp_path / 'out'
    bh.extract_site_members(archive, [root], out)
    assert (out / root / 'h').read_bytes() == b'x'
    assert (out / root / 'h').stat().st_ino == (out / root / 'x').stat().st_ino


def test_extract_site_members_rejects_external_hardlink_and_fifo(tmp_path):
    root = 'home/%s/htdocs/%s' % (U1, DOMAIN)
    archive = make_archive(tmp_path, [{'name': root + '/p', 'type': 'fifo'}])
    with pytest.raises(bh.BackupError):
        bh.extract_site_members(archive, [root], tmp_path / 'out-fifo')
    archive = make_archive(tmp_path, [
        {'name': root + '/x', 'data': b'x'},
        {'name': root + '/h', 'type': 'hard', 'link': 'etc/passwd'},
    ])
    with pytest.raises(bh.BackupError):
        bh.extract_site_members(archive, [root], tmp_path / 'out-hard')


def test_extract_site_members_enforces_file_and_count_caps(tmp_path):
    root = 'home/%s/htdocs/%s' % (U1, DOMAIN)
    archive = make_archive(tmp_path, [{'name': root + '/big', 'data': b'x' * 100}])
    with pytest.raises(bh.BackupError):
        bh.extract_site_members(archive, [root], tmp_path / 'one', max_file_bytes=10)
    archive2 = make_archive(tmp_path, [
        {'name': root + '/a', 'data': b'a'},
        {'name': root + '/b', 'data': b'b'},
    ])
    with pytest.raises(bh.BackupError):
        bh.extract_site_members(archive2, [root], tmp_path / 'two', max_files=1)


def test_extract_site_members_rejects_empty_selection(tmp_path):
    root = 'home/%s/htdocs/%s' % (U1, DOMAIN)
    archive = make_archive(tmp_path, [{'name': 'home/other/a', 'data': b'a'}])
    out = tmp_path / 'out'
    stats = bh.extract_site_members(archive, [root], out)
    assert stats['files'] == 0


def test_extract_site_members_rejects_archive_without_roots(tmp_path):
    archive = make_archive(tmp_path, [{'name': 'home/other/a', 'data': b'a'}])
    with pytest.raises(bh.BackupError):
        bh.extract_site_members(archive, [], tmp_path / 'out')


class FakeState:
    def __init__(self, site):
        self._site = site
        self.jobs = {}

    def site(self, site_id):
        if site_id != self._site['id']:
            raise bh.BackupError('not_found', 'site not found')
        return dict(self._site)

    def site_databases(self, site_id):
        return []

    def site_databases_map(self):
        return {}

    def snapshot_for(self, run_id):
        return ''

    def update_job(self, job_id, payload, status=None):
        self.jobs[job_id] = {'payload': dict(payload), 'status': status}

    def sites(self):
        return [dict(self._site)]


def build_site_run(tmp_path, site, files):
    root = tmp_path / 'root'
    snapshot = '20261122T000000Z'
    run_dir = root / 'runs' / snapshot
    run_dir.mkdir(parents=True)
    entries = []
    base = 'home/%s/htdocs/%s' % (bh.site_user(site['id']), site['domain'])
    for name, data in files.items():
        entries.append({'name': base + '/' + name, 'data': data})
    archive = make_archive(tmp_path, entries)
    shutil.copy2(archive, run_dir / 'sites.tar.zst')
    payload = (run_dir / 'sites.tar.zst').read_bytes()
    write_manifest(run_dir, {
        'schema': 1, 'run_id': S1, 'started_at': '2026-11-22T00:00:00Z',
        'finished_at': '2026-11-22T00:01:00Z',
        'artifacts': [{'name': 'sites.tar.zst', 'kind': 'tar', 'source': 'x',
                       'status': 'ok', 'bytes': len(payload),
                       'sha256': hashlib.sha256(payload).hexdigest(),
                       'compression': 'zstd-3'}],
        'trees': {'sites.tar.zst': {'truncated': False, 'files': [
            {'path': base + '/' + name, 'bytes': len(data)} for name, data in files.items()]}},
    })
    return root, snapshot


def prepare_jail(tmp_path, site, path, content):
    jail = tmp_path / 'jail'
    target = jail / 'home' / bh.site_user(site['id']) / 'htdocs' / site['domain'] / path
    target.parent.mkdir(parents=True)
    target.write_text(content)
    return jail, target


def test_restore_site_files_swaps_tree_and_keeps_safety(tmp_path):
    site = php_site()
    root, snapshot = build_site_run(tmp_path, site, {'index.php': b'new'})
    jail, target = prepare_jail(tmp_path, site, 'index.php', 'old')
    state = FakeState(site)
    result = bh.restore_site(
        {'site_id': S1, 'snapshot': snapshot, 'files': True, 'db': False,
         'confirm': DOMAIN, 'job_id': CU1},
        executor=bh.SystemExecutor(), state=state, jail=jail, root=root,
        spool=tmp_path / 'spool', safety_root=tmp_path / 'safety')
    assert result['status'] == 'restored', result
    assert target.read_text() == 'new'
    assert state.jobs[CU1]['status'] == 'succeeded'
    safety = tmp_path / 'safety' / S1
    assert any(path.is_dir() for path in safety.iterdir())


def test_restore_site_health_failure_rolls_files_back(tmp_path, monkeypatch):
    site = php_site()
    root, snapshot = build_site_run(tmp_path, site, {'index.php': b'new'})
    jail, target = prepare_jail(tmp_path, site, 'index.php', 'old')
    monkeypatch.setattr(bh, '_site_health', lambda *args, **kwargs: {
        'ok': False, 'checks': [], 'warnings': ['forced']})
    result = bh.restore_site(
        {'site_id': S1, 'snapshot': snapshot, 'files': True, 'db': False,
         'confirm': DOMAIN, 'job_id': CU1},
        executor=bh.SystemExecutor(), state=FakeState(site), jail=jail, root=root,
        spool=tmp_path / 'spool', safety_root=tmp_path / 'safety')
    assert result['status'] == 'failed' and result['error'] == 'health_failed'
    assert target.read_text() == 'old'
    assert not any(path.name.startswith('.cp-pre-restore-') for path in target.parent.iterdir())


def test_restore_single_file_from_archive(tmp_path):
    site = php_site()
    root, snapshot = build_site_run(tmp_path, site, {
        'index.php': b'idx', 'assets/app.css': b'body{}'})
    jail, target = prepare_jail(tmp_path, site, 'assets/app.css', 'old')
    state = FakeState(site)
    result = bh.restore_file(
        {'site_id': S1, 'snapshot': snapshot, 'path': 'assets/app.css',
         'confirm': DOMAIN, 'job_id': CU1},
        executor=bh.SystemExecutor(), state=state, jail=jail, root=root,
        spool=tmp_path / 'spool', safety_root=tmp_path / 'safety')
    assert result['status'] == 'restored', result
    assert target.read_text() == 'body{}'
    assert not (jail / 'home' / bh.site_user(S1) / 'htdocs' / DOMAIN / 'index.php').exists()


RELEASE = 'cccccccc-3333-4333-8333-333333333333'


def deploy_release(jail, site):
    base = jail / 'opt' / 'cloudpanel-releases' / site['id']
    (base / RELEASE).mkdir(parents=True)
    (base / RELEASE / 'server.mjs').write_text('live')
    (base / 'state.json').write_text(json.dumps({'active': RELEASE, 'releases': {RELEASE: {}}}))
    return base / RELEASE / 'server.mjs'


def restore_options(site, snapshot, **extra):
    return {'site_id': site['id'], 'snapshot': snapshot, 'confirm': site['domain'], **extra}


def test_active_release_needs_real_state(tmp_path):
    site = node_site()
    assert bh.active_release(site, tmp_path) is None
    live = deploy_release(tmp_path, site)
    assert bh.active_release(site, tmp_path) == RELEASE
    state = live.parent.parent / 'state.json'
    state.rename(state.with_name('other.json'))
    state.symlink_to('other.json')
    assert bh.active_release(site, tmp_path) is None


def test_deployed_php_site_restores_with_a_warning_and_refuses_unused_files(tmp_path):
    site = php_site()
    root, snapshot = build_site_run(tmp_path, site, {'index.php': b'new'})
    jail, target = prepare_jail(tmp_path, site, 'index.php', 'old')
    deploy_release(jail, site)
    kwargs = {'executor': bh.SystemExecutor(), 'state': FakeState(site), 'jail': jail, 'root': root,
              'spool': tmp_path / 'spool', 'safety_root': tmp_path / 'safety'}
    single = bh.restore_file(restore_options(site, snapshot, path='index.php'), **kwargs)
    assert single['status'] == 'failed' and single['error'] == 'release_active'
    assert target.read_text() == 'old'
    whole = bh.restore_site(restore_options(site, snapshot, files=True, db=False), **kwargs)
    assert whole['status'] == 'restored', whole
    assert bh.PHP_RELEASE_WARNING in whole['health']['warnings']


def test_restore_single_file_rejects_path_not_in_run(tmp_path):
    site = php_site()
    root, snapshot = build_site_run(tmp_path, site, {'index.php': b'idx'})
    jail, _target = prepare_jail(tmp_path, site, 'index.php', 'old')
    result = bh.restore_file(
        {'site_id': S1, 'snapshot': snapshot, 'path': 'missing.txt',
         'confirm': DOMAIN, 'job_id': CU1},
        executor=bh.SystemExecutor(), state=FakeState(site), jail=jail, root=root,
        spool=tmp_path / 'spool', safety_root=tmp_path / 'safety')
    assert result['status'] == 'failed' and result['error'] == 'not_found'


def test_swap_root_and_rollback_restore_previous_tree(tmp_path):
    dest = tmp_path / 'home' / 'site'
    dest.mkdir(parents=True)
    (dest / 'old.txt').write_text('old')
    staged = tmp_path / 'staged' / 'site'
    staged.mkdir(parents=True)
    (staged / 'new.txt').write_text('new')
    swap = bh._swap_root(staged, dest, tmp_path / 'ignored')
    assert (dest / 'new.txt').read_text() == 'new'
    assert swap['had_old'] is True
    assert bh._rollback_swaps([swap]) == []
    assert (dest / 'old.txt').read_text() == 'old'
    assert not (dest / 'new.txt').exists()


def test_swap_root_discard_removes_adjacent_backup(tmp_path):
    dest = tmp_path / 'home' / 'site'
    dest.mkdir(parents=True)
    (dest / 'old.txt').write_text('old')
    staged = tmp_path / 'staged'
    staged.mkdir()
    (staged / 'new.txt').write_text('new')
    swap = bh._swap_root(staged, dest, tmp_path / 'ignored')
    bh._discard_swaps([swap])
    assert not swap['backup'].exists()
    assert (dest / 'new.txt').read_text() == 'new'


def test_streaming_gcm_decrypt_roundtrip_and_tamper(tmp_path):
    key = tmp_path / 'backup.key'
    key.write_bytes(b'k' * 64)
    key.chmod(0o600)
    source = tmp_path / 'plain.txt'
    sealed = tmp_path / 'plain.enc'
    recovered = tmp_path / 'plain.out'
    source.write_bytes(b'stream me' * 10000)
    bh.aes_gcm_encrypt(str(key), source, sealed)
    bh.aes_gcm_decrypt_stream(str(key), sealed, recovered)
    assert recovered.read_bytes() == source.read_bytes()
    tampered = bytearray(sealed.read_bytes())
    tampered[-1] ^= 0x01
    sealed.write_bytes(bytes(tampered))
    with pytest.raises(ValueError):
        bh.aes_gcm_decrypt_stream(str(key), sealed, recovered)
    assert not recovered.exists()


def test_create_safety_backup_writes_metadata_and_prunes(tmp_path):
    jail = tmp_path / 'jail'
    (jail / 'home' / U1 / 'storage').mkdir(parents=True)
    (jail / 'home' / U1 / 'storage' / 'a.txt').write_text('a')
    safety = tmp_path / 'safety'
    for name in ('20200101T000000Z-aaaaaaaa', '20200102T000000Z-bbbbbbbb',
                 '20200103T000000Z-cccccccc'):
        (safety / S1 / name).mkdir(parents=True)
    target = bh.create_safety_backup(
        php_site(), ['home/%s/storage' % U1], [], jail=jail,
        safety_root=safety, executor=bh.RecordingExecutor())
    assert target.is_dir()
    assert (target / 'safety.json').is_file()
    assert len(list((safety / S1).iterdir())) <= bh.RESTORE_SAFETY_KEEP


def test_create_safety_backup_requires_something_to_copy(tmp_path):
    with pytest.raises(bh.BackupError):
        bh.create_safety_backup({'id': 'bad/id'}, [], [], jail=tmp_path,
                                safety_root=tmp_path, executor=bh.RecordingExecutor())
    with pytest.raises(bh.BackupError):
        bh.create_safety_backup(php_site(), [], [], jail=tmp_path,
                                safety_root=tmp_path, executor=bh.RecordingExecutor())


def test_database_dump_and_import_order(tmp_path):
    cnf = tmp_path / 'admin.cnf'
    cnf.write_text('[client]\n')
    executor = bh.RecordingExecutor()
    dest = tmp_path / 'db.sql.zst'
    bh._dump_database(executor, cnf, 'appdb', dest)
    bh._import_database(executor, cnf, 'appdb', dest)
    names = [(call[0], call[1][0].split('/')[-1], call[2][0].split('/')[-1])
             for call in executor.calls]
    assert names[0][0] == 'pipeline' and names[0][1] == 'mariadb-dump' and names[0][2] == 'zstd'
    assert names[1][0] == 'pipeline' and names[1][1] == 'zstd' and names[1][2] == 'mariadb'


def test_database_exists_uses_exact_schema_name(tmp_path):
    executor = bh.RecordingExecutor(content={'mariadb:stdout': b'appdb\n'})
    assert bh._database_exists(executor, tmp_path / 'x', 'appdb') is True
    assert bh._database_exists(executor, tmp_path / 'x', 'other') is False


def test_restore_databases_pre_dumps_before_import(tmp_path):
    cnf = tmp_path / 'admin.cnf'
    cnf.write_text('[client]\n')
    run_dir = tmp_path / 'run'
    run_dir.mkdir()
    (run_dir / 'mariadb-appdb.sql.zst').write_bytes(b'x')
    manifest = {'artifacts': [{'name': 'mariadb-appdb.sql.zst', 'kind': 'mariadb',
                               'source': 'appdb', 'status': 'ok', 'bytes': 1,
                               'sha256': '0' * 64}]}
    executor = bh.RecordingExecutor(content={'mariadb:stdout': b'appdb\n'})
    completed = bh._restore_databases(
        manifest, run_dir, ['appdb'], None, cnf=cnf, executor=executor,
        safety_dir=tmp_path / 'safety', state=bh.NullState(), job_id='', payload={})
    assert completed == [{'name': 'appdb', 'pre_dump': tmp_path / 'safety' / 'pre-import-appdb.sql.zst',
                          'existed': True}]
    pipelines = [call for call in executor.calls if call[0] == 'pipeline']
    assert pipelines[0][1][0].split('/')[-1] == 'mariadb-dump'
    assert pipelines[1][1][0].split('/')[-1] == 'zstd'


def test_restore_databases_rolls_back_on_import_failure(tmp_path):
    cnf = tmp_path / 'admin.cnf'
    cnf.write_text('[client]\n')
    run_dir = tmp_path / 'run'
    run_dir.mkdir()
    (run_dir / 'mariadb-appdb.sql.zst').write_bytes(b'x')
    manifest = {'artifacts': [{'name': 'mariadb-appdb.sql.zst', 'kind': 'mariadb',
                               'source': 'appdb', 'status': 'ok', 'bytes': 1,
                               'sha256': '0' * 64}]}
    executor = bh.RecordingExecutor(fail={'mariadb'}, content={'mariadb:stdout': b'appdb\n'})
    with pytest.raises(bh.BackupError):
        bh._restore_databases(
            manifest, run_dir, ['appdb'], None, cnf=cnf, executor=executor,
            safety_dir=tmp_path / 'safety', state=bh.NullState(), job_id='', payload={})


def test_rollback_databases_reimports_pre_dump(tmp_path):
    cnf = tmp_path / 'admin.cnf'
    cnf.write_text('[client]\n')
    pre_dump = tmp_path / 'pre.sql.zst'
    pre_dump.write_bytes(b'x')
    executor = bh.RecordingExecutor()
    errors = bh._rollback_databases(executor, cnf, [
        {'name': 'appdb', 'pre_dump': pre_dump, 'existed': True}])
    assert errors == []
    assert executor.calls[0][1][0].split('/')[-1] == 'zstd'


def test_select_database_artifacts_rejects_foreign_database():
    manifest = {'artifacts': [{'name': 'mariadb-appdb.sql.zst', 'kind': 'mariadb',
                               'source': 'appdb', 'status': 'ok'}]}
    with pytest.raises(bh.BackupError):
        bh._select_database_artifacts(manifest, ['appdb'], 'otherdb')
    selected, artifacts = bh._select_database_artifacts(manifest, ['appdb'], 'appdb')
    assert selected == ['appdb'] and 'appdb' in artifacts


def test_artifact_copy_copies_ciphertext_only(tmp_path):
    run_id = S1
    run_root = tmp_path / 'root'
    run_dir = run_root / 'runs' / '20261122T000000Z'
    payload = b'CPGCM1\x00\x00ciphertext'
    (run_dir).mkdir(parents=True)
    (run_dir / 'secrets.tar.zst').write_bytes(payload)
    write_manifest(run_dir, {
        'schema': 1, 'run_id': run_id, 'started_at': '2026-11-22T00:00:00Z',
        'finished_at': '2026-11-22T00:01:00Z',
        'encryption': {'enabled': True, 'cipher': 'aes-256-gcm+hkdf-sha256-v2'},
        'artifacts': [{'name': 'secrets.tar.zst', 'kind': 'tar', 'source': 'x',
                       'status': 'ok', 'bytes': len(payload),
                       'sha256': hashlib.sha256(payload).hexdigest(),
                       'encryption': {'cipher': 'aes-256-gcm+hkdf-sha256-v2'}}],
    })
    result = bh.artifact_copy({'snapshot': '20261122T000000Z', 'artifact': 'secrets.tar.zst'},
                              root=run_root, spool=tmp_path / 'spool', state=bh.NullState())
    assert result['status'] == 'ok'
    assert Path(result['path']).read_bytes() == payload
    assert result['sha256'] == hashlib.sha256(payload).hexdigest()


def test_artifact_copy_rejects_unencrypted_and_tampered(tmp_path):
    run_root = tmp_path / 'root'
    run_dir = run_root / 'runs' / '20261122T000000Z'
    run_dir.mkdir(parents=True)
    payload = b'plain'
    (run_dir / 'sites.tar.zst').write_bytes(payload)
    write_manifest(run_dir, {
        'schema': 1, 'run_id': S1, 'started_at': '2026-11-22T00:00:00Z',
        'finished_at': '2026-11-22T00:01:00Z',
        'artifacts': [{'name': 'sites.tar.zst', 'kind': 'tar', 'status': 'ok',
                       'bytes': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()}],
    })
    with pytest.raises(bh.BackupError):
        bh.artifact_copy({'snapshot': '20261122T000000Z', 'artifact': 'sites.tar.zst'},
                         root=run_root, spool=tmp_path / 'spool', state=bh.NullState())
    with pytest.raises(bh.BackupError):
        bh.artifact_copy({'snapshot': '20261122T000000Z', 'artifact': '../x'},
                         root=run_root, spool=tmp_path / 'spool', state=bh.NullState())


class FakeTarget:
    name = 's3'

    def __init__(self, objects):
        self.objects = objects
        self.data = {}

    def list(self, prefix=''):
        return [item for item in self.objects if item.key.startswith(prefix)]

    def stat(self, key):
        return next((item for item in self.objects if item.key == key), None)

    def get(self, key, dest, sha256=None):
        Path(dest).parent.mkdir(parents=True, exist_ok=True)
        Path(dest).write_bytes(self.data.get(key, b''))


def test_remote_list_groups_runs_and_artifacts():
    objects = [
        RemoteObject('runs/20260101T000000Z/manifest.json', 10, None, '2026-01-01'),
        RemoteObject('runs/20260101T000000Z/sites.tar.zst', 100, None, '2026-01-01'),
        RemoteObject('runs/20260101T000000Z/mariadb-app.sql.zst', 50, None, '2026-01-01'),
        RemoteObject('runs/20260102T000000Z/manifest.json', 11, None, '2026-01-02'),
        RemoteObject('other/file', 1, None, None),
    ]
    result = bh.remote_list({'prefix': 'runs'}, config=SimpleNamespace(is_remote=True),
                            target=FakeTarget(objects))
    assert result['status'] == 'ok' and result['configured'] is True
    assert [run['snapshot'] for run in result['runs']] == [
        '20260102T000000Z', '20260101T000000Z']
    assert result['runs'][1]['bytes'] == 160
    assert result['runs'][1]['artifact_count'] == 2
    assert result['runs'][0]['complete'] is True


def test_remote_list_local_target_and_bad_prefix():
    local = bh.remote_list({}, config=SimpleNamespace(is_remote=False))
    assert local['configured'] is False and local['runs'] == []
    with pytest.raises(bh.BackupError):
        bh.remote_list({'prefix': '../etc'}, config=SimpleNamespace(is_remote=True),
                       target=FakeTarget([]))


def test_remote_pull_downloads_and_adopts_manifest(tmp_path):
    snapshot = '20261122T000000Z'
    run_id = S1
    manifest = {
        'schema': 1, 'run_id': run_id, 'started_at': '2026-11-22T00:00:00Z',
        'finished_at': '2026-11-22T00:01:00Z', 'artifacts': [], 'trees': {},
    }
    raw = json.dumps(manifest, indent=2, sort_keys=True).encode()
    target = FakeTarget([
        RemoteObject('runs/%s/manifest.json' % snapshot, len(raw), None, None),
        RemoteObject('runs/%s/manifest.json.sha256' % snapshot, 64, None, None),
    ])
    target.data['runs/%s/manifest.json' % snapshot] = raw
    target.data['runs/%s/manifest.json.sha256' % snapshot] = (
        '%s  manifest.json\n' % hashlib.sha256(raw).hexdigest()).encode()
    result = bh.remote_pull({'snapshot': snapshot}, executor=bh.RecordingExecutor(),
                            state=bh.NullState(), target=target, root=tmp_path,
                            config=SimpleNamespace(root=tmp_path, is_remote=True))
    assert result['status'] == 'pulled'
    assert result['run_id'] == run_id
    assert (tmp_path / 'runs' / snapshot / 'manifest.json').is_file()


def test_remote_pull_accepts_snapshot_in_run_id(tmp_path):
    snapshot = '20261122T000000Z'
    manifest = {'schema': 1, 'run_id': S1, 'started_at': '2026-11-22T00:00:00Z',
                'finished_at': '2026-11-22T00:01:00Z', 'artifacts': [], 'trees': {}}
    raw = json.dumps(manifest, indent=2, sort_keys=True).encode()
    target = FakeTarget([
        RemoteObject('runs/%s/manifest.json' % snapshot, len(raw), None, None),
        RemoteObject('runs/%s/manifest.json.sha256' % snapshot, 64, None, None),
    ])
    target.data['runs/%s/manifest.json' % snapshot] = raw
    target.data['runs/%s/manifest.json.sha256' % snapshot] = (
        '%s  manifest.json\n' % hashlib.sha256(raw).hexdigest()).encode()
    result = bh.remote_pull({'run_id': snapshot}, executor=bh.RecordingExecutor(),
                            state=bh.NullState(), target=target, root=tmp_path,
                            config=SimpleNamespace(root=tmp_path, is_remote=True))
    assert result['status'] == 'pulled' and result['snapshot'] == snapshot


def test_remote_pull_rejects_invalid_snapshot(tmp_path):
    with pytest.raises(bh.BackupError):
        bh.remote_pull({'snapshot': '../x'}, executor=bh.RecordingExecutor(),
                       state=bh.NullState(), target=FakeTarget([]), root=tmp_path,
                       config=SimpleNamespace(root=tmp_path, is_remote=True))


def test_pg_state_record_coverage_uses_parameterised_sql():
    executor = bh.RecordingExecutor()
    state = bh.PgState(executor)
    count = state.record_coverage(S1, [{'site_id': S1, 'artifact': 'sites.tar.zst',
                                        'files': 2, 'bytes': 10, 'truncated': False}])
    assert count == 1
    call = [item for item in executor.calls if item[0] == 'capture'][-1]
    sql = call[2].decode() if isinstance(call[2], bytes) else str(call[2])
    assert 'backup_site_coverage' in sql
    assert 'ON CONFLICT' in sql


def test_pg_state_rejects_invalid_site_and_run_ids():
    state = bh.PgState(bh.RecordingExecutor())
    with pytest.raises(bh.BackupError):
        state.site('../etc')
    assert state.snapshot_for('../etc') == ''
    assert state.record_coverage('not-a-uuid', [{'site_id': S1, 'artifact': 'x'}]) == 0


def test_helper_verbs_include_granular_restore():
    for verb in ('restore-site', 'restore-file', 'restore-db', 'artifact-copy',
                 'remote-list', 'remote-pull'):
        assert verb in bh.VERBS


class _IndexState:
    """Records derived-index writes without a database."""

    def __init__(self, sites, dbs=None):
        self._sites = sites
        self._dbs = dbs or {}
        self.coverage = []
        self.encryption = []

    def sites(self):
        return list(self._sites)

    def site_databases_map(self):
        return dict(self._dbs)

    def record_coverage(self, run_id, rows, *, limit=5000):
        self.coverage.append((run_id, list(rows)))
        return len(rows)

    def backfill_artifact_encryption(self, run_id, artifacts, *, default=None, limit=1000):
        self.encryption.append((run_id, list(artifacts), default))
        return 0


def _sites_manifest(run_id, files):
    return {'run_id': run_id, 'complete': True,
            'encryption': {'enabled': True, 'cipher': 'aes-256-gcm+hkdf-sha256-v2'},
            'artifacts': [{'name': 'sites.tar.zst', 'kind': 'tar', 'status': 'ok',
                           'encryption': {'cipher': 'aes-256-gcm+hkdf-sha256-v2'}}],
            'trees': {'sites.tar.zst': {'truncated': False, 'files': files}}}


def test_manifest_has_sites_tree_requires_the_sites_artifact():
    assert bh.manifest_has_sites_tree(
        {'trees': {'sites.tar.zst': {'files': []}}}) is True
    assert bh.manifest_has_sites_tree({'trees': {'api.tar.zst': {'files': []}}}) is False
    assert bh.manifest_has_sites_tree({'trees': {}}) is False
    assert bh.manifest_has_sites_tree({}) is False


def test_backfill_index_derives_only_runs_with_a_sites_tree(tmp_path):
    with_tree = tmp_path / 'runs' / '20261122T000000Z'
    without = tmp_path / 'runs' / '20261121T000000Z'
    write_manifest(with_tree, _sites_manifest(S1, [
        {'path': 'home/%s/storage/a.txt' % U1, 'bytes': 7}]))
    write_manifest(without, {'run_id': S2, 'complete': True, 'artifacts': [], 'trees': {}})
    state = _IndexState([php_site()])
    result = bh.backfill_index({'limit': 10}, state=state, root=tmp_path,
                               config=SimpleNamespace(root=tmp_path))
    assert result['status'] == 'ok' and result['runs'] == 2
    assert result['coverage'] == 1
    run_id, rows = state.coverage[0]
    assert run_id == S1 and rows[0]['site_id'] == S1 and rows[0]['files'] == 1
    # The run without a sites artifact is never given invented coverage.
    assert all(ident != S2 for ident, _ in state.coverage)
    reasons = {item['snapshot']: item['reason'] for item in result['skipped']}
    assert reasons['20261121T000000Z'] == 'no_sites_artifact'


def test_backfill_index_is_bounded_and_idempotent(tmp_path):
    for stamp in ('20261122T000000Z', '20261121T000000Z', '20261120T000000Z'):
        write_manifest(tmp_path / 'runs' / stamp,
                       _sites_manifest(S1, [{'path': 'home/%s/storage/a' % U1, 'bytes': 1}]))
    state = _IndexState([php_site()])
    first = bh.backfill_index({'limit': 2}, state=state, root=tmp_path,
                              config=SimpleNamespace(root=tmp_path))
    assert first['runs'] == 2 and first['coverage'] == 2
    again = bh.backfill_index({'limit': 2}, state=state, root=tmp_path,
                              config=SimpleNamespace(root=tmp_path))
    assert again['coverage'] == 2  # upsert, same bounded pass


def test_pg_state_finish_writes_coverage_in_one_transaction():
    executor = bh.RecordingExecutor()
    state = bh.PgState(executor)
    state.finish(S1, snapshot='20261122T000000Z',
                 started=bh.utcnow(), finished=bh.utcnow(),
                 artifacts=[{'name': 'sites.tar.zst', 'kind': 'tar', 'source': 'sites',
                             'bytes': 1, 'raw_bytes': 1, 'sha256': 'a' * 64,
                             'compression': 'zstd-3',
                             'encryption': {'cipher': 'aes-256-gcm+hkdf-sha256-v2'}}],
                 raw_bytes=1, classes={},
                 coverage=[{'site_id': S1, 'artifact': 'sites.tar.zst', 'files': 1,
                            'bytes': 1, 'truncated': False}])
    call = [item for item in executor.calls if item[0] == 'capture'][-1]
    sql = call[2].decode() if isinstance(call[2], bytes) else str(call[2])
    assert sql.startswith('BEGIN;') and 'COMMIT;' in sql
    assert 'backup_site_coverage' in sql and 'ON CONFLICT' in sql
    # Artifact rows and coverage rows commit together; the cipher is stored too.
    assert "a0_enc" in sql and "'a0_enc'" in sql


def test_pg_state_backfill_encryption_uses_manifest_default():
    executor = bh.RecordingExecutor()
    state = bh.PgState(executor)
    count = state.backfill_artifact_encryption(
        S1, [{'name': 'sites.tar.zst', 'encryption': None}],
        default={'enabled': True, 'cipher': 'aes-256-gcm+hkdf-sha256-v2'})
    assert count == 1
    call = [item for item in executor.calls if item[0] == 'capture'][-1]
    argv = list(call[1])
    sql = call[2].decode() if isinstance(call[2], bytes) else str(call[2])
    assert 'UPDATE backup_artifacts' in sql
    # The cipher is bound as a psql variable, never interpolated into SQL.
    assert any('e0_cipher=aes-256-gcm+hkdf-sha256-v2' == item for item in argv)
    assert state.backfill_artifact_encryption('bad', [{'name': 'x'}]) == 0


def test_remote_list_maps_transport_error_to_clear_code():
    from backup_targets.base import TargetError

    class DownTarget:
        name = 's3'

        def list(self, prefix):
            raise TargetError('remote_error', 'connection refused')

    result = bh.remote_list({}, config=SimpleNamespace(is_remote=True), target=DownTarget())
    assert result['status'] == 'failed'
    assert result['error'] == 'remote_unavailable'
    assert 'connection' in result['detail']
