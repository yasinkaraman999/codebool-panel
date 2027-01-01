"""Backup engine: atomic commit, manifest, hashes, failure injection, verify."""
import json
import os
from pathlib import Path

import pytest

import backup_helper as bh
from backup_util import manifest_of, run, write_config, write_tree


def setup(tmp_path, **kwargs):
    source = write_tree(tmp_path / 'src')
    config_path = write_config(tmp_path, source_root=source, **kwargs)
    return bh.load_config(config_path)


def test_run_commits_manifest_hashes_and_latest(tmp_path):
    config = setup(tmp_path)
    executor = bh.RecordingExecutor()
    result = run(tmp_path, config, executor=executor)
    assert result['status'] == 'succeeded', result
    run_dir = Path(result['path'])
    names = {item['name'] for item in manifest_of(result)['artifacts']}
    assert {'site-demophp.tar.zst', 'configs.tar.zst', 'secrets.tar.zst', 'control-db.dump.zst'} <= names
    assert (run_dir / 'manifest.json').stat().st_mode & 0o777 == 0o600
    assert (run_dir / 'manifest.json.sha256').is_file()
    latest = (Path(config.root) / 'latest').resolve()
    assert latest == run_dir.resolve()
    for item in manifest_of(result)['artifacts']:
        if item['status'] == 'ok':
            assert bh.sha256_file(run_dir / item['name']) == item['sha256']
            assert (run_dir / item['name']).stat().st_mode & 0o777 == 0o600
    assert not list((Path(config.root) / 'runs').glob('.incoming-*'))
    # Secrets are hashed but their literal contents never appear in the manifest.
    text = (run_dir / 'manifest.json').read_text()
    assert 'not-a-real-token' not in text and 'user=root' not in text
    assert bh.verify_run(run_dir, executor=executor)['status'] == 'ok'


def test_artifact_names_are_allowlisted(tmp_path):
    config = setup(tmp_path)
    result = run(tmp_path, config)
    for item in manifest_of(result)['artifacts']:
        assert bh.ARTIFACT_RE.match(item['name'])
        assert item['mode'] == '0600' or item['status'] == 'skipped'


def test_second_run_in_the_same_lock_returns_busy(tmp_path):
    config = setup(tmp_path)
    lock = Path(tmp_path) / 'backup.lock'
    with bh.FileLock(lock):
        with pytest.raises(bh.Busy):
            bh.take_run({'lock': str(lock)}, config=config,
                        executor=bh.RecordingExecutor(), state=bh.NullState())


def test_partial_dump_leaves_no_run_directory_or_latest(tmp_path):
    config = setup(tmp_path)
    result = run(tmp_path, config, executor=bh.RecordingExecutor(fail={'pg_dump'}))
    assert result['status'] == 'failed'
    assert result['error_code'] == 'dump_failed'
    assert list((Path(config.root) / 'runs').iterdir()) == []
    assert not (Path(config.root) / 'latest').exists()


def test_disk_guard_fails_before_any_write(tmp_path):
    config = setup(tmp_path, guards={'min_free_bytes': 1 << 50, 'min_free_pct': 0})
    result = run(tmp_path, config)
    assert result['status'] == 'failed'
    assert result['error_code'] == 'insufficient_space'
    assert list((Path(config.root) / 'runs').iterdir()) == []


def test_a_refused_run_leaves_the_queue(tmp_path):
    """Still queued, it would look active and block every later backup."""
    config = setup(tmp_path, guards={'min_free_bytes': 1 << 50, 'min_free_pct': 0})
    waiting, failed = ['3b0a4a4e-0f5e-4a51-9a3e-0c7f3a5b9d10'], []

    class Queue(bh.NullState):
        def claim(self, run_id=None, trigger='schedule', actor_id=None, create=True):
            assert not create
            return (waiting.pop(), 'customer') if waiting else (None, None)

        def fail(self, run_id, code, detail):
            failed.append((run_id, code))

    for _ in range(2):  # the second time nothing waits: no row is made up
        result = bh.take_run({'lock': str(tmp_path / 'backup.lock')}, config=config,
                             executor=bh.RecordingExecutor(), state=Queue())
        assert result['error_code'] == 'insufficient_space'
    assert failed == [('3b0a4a4e-0f5e-4a51-9a3e-0c7f3a5b9d10', 'insufficient_space')]


def test_retention_prunes_old_run_directories(tmp_path):
    config = setup(tmp_path, retention={'daily': 1, 'weekly': 0, 'monthly': 0,
                                        'keep_last': 1, 'min_runs': 1})
    import datetime
    base = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    snapshots = []
    for day in range(3):
        result = run(tmp_path, config, when=base + datetime.timedelta(days=day))
        assert result['status'] == 'succeeded'
        snapshots.append(result['snapshot'])
    remaining = sorted(item.name for item in (Path(config.root) / 'runs').iterdir())
    assert remaining == [snapshots[-1]]


def test_verify_detects_tampered_artifact(tmp_path):
    config = setup(tmp_path)
    result = run(tmp_path, config)
    run_dir = Path(result['path'])
    control = next(item for item in manifest_of(result)['artifacts']
                   if item['name'] == 'control-db.dump.zst')
    path = run_dir / 'control-db.dump.zst'
    payload = bytearray(path.read_bytes())
    payload[0] ^= 0xFF
    path.write_bytes(payload)
    checked = bh.verify_run(run_dir, executor=bh.RecordingExecutor())
    assert checked['status'] == 'failed'
    assert any('control-db.dump.zst' in item for item in checked['errors'])


def test_verify_detects_missing_artifact(tmp_path):
    config = setup(tmp_path)
    result = run(tmp_path, config)
    (Path(result['path']) / 'site-demophp.tar.zst').unlink()
    checked = bh.verify_run(Path(result['path']), executor=bh.RecordingExecutor())
    assert checked['status'] == 'failed'


def test_list_runs_reads_target_without_database(tmp_path):
    config = setup(tmp_path)
    first = run(tmp_path, config)
    listing = bh.list_runs(config.root)
    assert listing['status'] == 'ok'
    assert listing['latest'] == first['snapshot']
    assert listing['runs'][0]['snapshot'] == first['snapshot']
    assert listing['total_bytes'] == first['bytes']


def test_resolve_run_rejects_traversal(tmp_path):
    config = setup(tmp_path)
    run(tmp_path, config)
    with pytest.raises(bh.BackupError):
        bh.resolve_run(config.root, '../../etc/passwd')


def test_no_secret_in_any_argv(tmp_path):
    config = setup(tmp_path)
    executor = bh.RecordingExecutor()
    run(tmp_path, config, executor=executor)
    for call in executor.calls:
        text = ' '.join(str(part) for part in call)
        assert 'not-a-real-token' not in text
        assert 'user=root' not in text


def test_tree_entries_counts_single_files_and_directories(tmp_path):
    """The real secrets spec mixes loose files with the certificate directory.

    Regression: os.walk() over a file yields nothing, so single-file sources
    (token, MariaDB cnf, CA key, api key, dhparams) were missing from
    trees.secrets and the manifest under-reported 4/11 members.
    """
    root = tmp_path / 'src'
    singles = [
        'etc/cloudpanel-control/token',
        'etc/cloudpanel-control/mariadb-admin.cnf',
        'etc/cloudpanel-control/local-ca.crt',
        'etc/cloudpanel-local-network/api.key',
        'var/lib/cloudpanel-local-network/ca/ca.key',
        'etc/nginx/ssl/dhparams.pem',
    ]
    for name in singles:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('x\n')
    certs = root / 'etc/nginx/ssl-certificates'
    certs.mkdir(parents=True)
    for name in ('node.demo.test.crt', 'node.demo.test.key',
                 'php.demo.test.crt', 'php.demo.test.key'):
        (certs / name).write_text('x\n')
    paths = singles[:5] + ['etc/nginx/ssl-certificates', 'etc/nginx/ssl/dhparams.pem']

    entries, truncated, total = bh.tree_entries(root, paths, [])

    assert truncated is False
    assert len(entries) == 11
    names = {entry['path'] for entry in entries}
    assert names >= set(singles)
    assert 'etc/nginx/ssl-certificates/' in names
    dirs = [entry for entry in entries if entry.get('dir')]
    assert [entry['path'] for entry in dirs] == ['etc/nginx/ssl-certificates/']
    assert all('sha256' not in entry for entry in dirs)
    files = [entry for entry in entries if not entry.get('dir')]
    assert len(files) == 10
    assert all('sha256' in entry and 'bytes' in entry for entry in files)
    assert total == sum(entry['bytes'] for entry in files)
