"""End-to-end helper integration for the rclone/S3 offsite path.

These tests drive the real `take_run`/`verify`/`prune`/`restore` code with a
recording executor and an in-memory rclone remote, so the only simulated part is
the network transport.
"""
import datetime
import json
import os
import shutil
from pathlib import Path

import pytest

import backup_helper as bh
from backup_util import write_tree
from test_backup_rclone import FakeRclone, sha


def make_config(tmp_path, remote, *, retention=None, keep_remote=None,
                prune_remote=True, **overrides):
    root = tmp_path / 'target'
    (root / 'runs').mkdir(parents=True, exist_ok=True)
    source = write_tree(tmp_path / 'src')
    key = tmp_path / 'backup.key'
    key.write_bytes(b'k' * 48)
    os.chmod(key, 0o600)
    payload = {
        'schema': 1,
        'root': str(root),
        'source_root': str(source),
        'target': {'name': 's3', 'remote': 'minio', 'bucket': 'backups',
                   'path': 'cloudpanel', 'config': str(tmp_path / 'rclone.conf'),
                   'retries': 1, 'retry_delay': 0},
        'retention': retention or {'daily': 7, 'weekly': 4, 'monthly': 3,
                                   'keep_last': 2, 'min_runs': 2},
        'keep_remote': keep_remote or retention or {'daily': 7, 'weekly': 4,
                                                   'monthly': 3, 'keep_last': 2,
                                                   'min_runs': 2},
        'guards': {'min_free_bytes': 0, 'min_free_pct': 0},
        'artifacts': {'sites': True, 'docker_volumes': False, 'secrets': True,
                      'api_code': False, 'control_db': True, 'mariadb': False,
                      'sqlite': False, 'pdns': False, 'configs': True},
        'exclude': [],
        'encrypt': True,
        'encrypt_key': str(key),
        'verify_remote_after_upload': True,
        'prune_remote': prune_remote,
        'alerts': {'stale_hours': 26},
    }
    payload.update(overrides)
    path = tmp_path / 'backup.json'
    path.write_text(json.dumps(payload))
    os.chmod(path, 0o600)
    return bh.load_config(path)


def make_remote(tmp_path, fake):
    config = tmp_path / 'rclone.conf'
    config.write_text('[minio]\ntype = s3\nprovider = Minio\n')
    os.chmod(config, 0o600)
    from backup_targets import RcloneTarget
    return RcloneTarget({'name': 's3', 'remote': 'minio', 'bucket': 'backups',
                         'path': 'cloudpanel', 'config': str(config),
                         'retries': 1, 'retry_delay': 0}, runner=fake,
                        sleep=lambda _delay: None)


def run(config, remote, tmp_path, *, when=None):
    return bh.take_run({'lock': str(tmp_path / 'backup.lock'), 'trigger': 'manual'},
                       config=config, executor=bh.RecordingExecutor(),
                       state=bh.NullState(), now=when, target=remote)


def test_run_uploads_verified_artifacts_and_manifest(tmp_path):
    fake = FakeRclone()
    config = make_config(tmp_path, fake)
    remote = make_remote(tmp_path, fake)
    result = run(config, remote, tmp_path)
    assert result['status'] == 'succeeded', result
    assert result['remote']['verified'] is True
    keys = sorted(fake.objects)
    assert any(key.endswith('/cloudpanel/%s/manifest.json' % result['snapshot']) for key in keys)
    assert any(key.endswith('/cloudpanel/%s/manifest.json.hmac' % result['snapshot']) for key in keys)
    assert any(key.endswith('site-demophp.tar.zst') for key in keys)
    assert result['remote']['uploaded'] == len(
        [item for item in result['artifacts'] if item['status'] == 'ok']) + 3


def test_remote_layout_has_no_runs_level(tmp_path):
    fake = FakeRclone()
    config = make_config(tmp_path, fake)
    remote = make_remote(tmp_path, fake)
    result = run(config, remote, tmp_path)
    assert result['status'] == 'succeeded', result
    for key in fake.objects:
        after_remote = key.split(':', 1)[1]
        assert after_remote.startswith('backups/cloudpanel/')
        assert '/runs/' not in after_remote


def test_partial_upload_marks_run_partial_and_keeps_local(tmp_path):
    fake = FakeRclone(fail_matches='manifest.json', fail_times=99)
    config = make_config(tmp_path, fake)
    remote = make_remote(tmp_path, fake)
    result = run(config, remote, tmp_path)
    assert result['status'] == 'partial', result
    assert result['error_code'] == 'remote_incomplete'
    assert Path(result['path'], 'manifest.json').is_file()
    assert not any(key.endswith('/manifest.json') for key in fake.objects)
    assert result['pruned'] == []


def test_remote_verify_reports_ok_and_detects_tamper(tmp_path):
    fake = FakeRclone()
    config = make_config(tmp_path, fake)
    remote = make_remote(tmp_path, fake)
    result = run(config, remote, tmp_path)
    checked = bh.verify_remote_run(remote, result['snapshot'],
                                   executor=bh.RecordingExecutor())
    assert checked['status'] == 'ok', checked
    assert checked['source'] == 'remote'
    # Flip one byte in the remote artifact; the next fetch must fail loudly.
    key = next(key for key in fake.objects if key.endswith('site-demophp.tar.zst'))
    payload = bytearray(fake.objects[key])
    payload[0] ^= 0xFF
    fake.objects[key] = bytes(payload)
    broken = bh.verify_remote_run(remote, result['snapshot'],
                                  executor=bh.RecordingExecutor())
    assert broken['status'] == 'failed'


def test_restore_drill_from_remote_only(tmp_path):
    fake = FakeRclone()
    config = make_config(tmp_path, fake)
    remote = make_remote(tmp_path, fake)
    result = run(config, remote, tmp_path)
    assert result['status'] == 'succeeded', result
    # Delete the local copy entirely: the remote is now the only source.
    shutil.rmtree(Path(config.root) / 'runs')
    (Path(config.root) / 'latest').unlink()
    destination = tmp_path / 'restore'
    restored = bh.restore(
        config.root,
        {'run': result['snapshot'], 'from': 'remote', 'into': 'files',
         'destination': str(destination), 'apply': True,
         'confirm': result['run_id']},
        executor=bh.RecordingExecutor(), config=config, target=remote)
    assert restored['status'] == 'restored', restored
    assert restored['source'] == 'remote'
    assert 'site-demophp.tar.zst' in restored['artifacts']


def test_remote_prune_uses_keep_remote_policy(tmp_path):
    fake = FakeRclone()
    config = make_config(
        tmp_path, fake,
        keep_remote={'daily': 0, 'weekly': 0, 'monthly': 0,
                     'keep_last': 1, 'min_runs': 1})
    remote = make_remote(tmp_path, fake)
    now = datetime.datetime(2026, 1, 10, tzinfo=datetime.timezone.utc)
    snaps, remote_pruned = [], []
    for day in range(3):
        result = run(config, remote, tmp_path, when=now + datetime.timedelta(days=day))
        assert result['status'] == 'succeeded', result
        snaps.append(result['snapshot'])
        remote_pruned.extend(result.get('remote_pruned') or [])
    # The newest run is kept; the two older remote runs are removed.
    remaining = sorted({key.split('/')[-2] for key in fake.objects if key.endswith('manifest.json')})
    assert remaining == [snaps[-1]]
    assert sorted(remote_pruned) == sorted(snaps[:2])


def test_local_copy_is_not_deleted_without_a_remote_manifest(tmp_path):
    fake = FakeRclone()
    config = make_config(
        tmp_path, fake,
        retention={'daily': 0, 'weekly': 0, 'monthly': 0,
                   'keep_last': 1, 'min_runs': 1})
    remote = make_remote(tmp_path, fake)
    old = Path(config.root) / 'runs' / '20200101T000000Z'
    old.mkdir(parents=True)
    (old / 'manifest.json').write_text('{}')
    result = run(config, remote, tmp_path,
                 when=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))
    assert result['status'] == 'succeeded', result
    assert old.is_dir()
    assert result['skipped_prune'] == ['20200101T000000Z']


def test_prune_runs_verb_handles_local_and_remote(tmp_path):
    fake = FakeRclone()
    config = make_config(
        tmp_path, fake,
        retention={'daily': 0, 'weekly': 0, 'monthly': 0,
                   'keep_last': 1, 'min_runs': 1},
        keep_remote={'daily': 0, 'weekly': 0, 'monthly': 0,
                     'keep_last': 1, 'min_runs': 1})
    remote = make_remote(tmp_path, fake)
    snaps = ['20260101T000000Z', '20260102T000000Z']
    for snapshot in snaps:
        run_dir = Path(config.root) / 'runs' / snapshot
        run_dir.mkdir(parents=True)
        (run_dir / 'manifest.json').write_text('{}')
        fake.objects['minio:backups/cloudpanel/%s/manifest.json' % snapshot] = b'{}'
    result = bh.prune_runs(config=config, target=remote, state=bh.NullState(),
                           now=datetime.datetime(2026, 2, 1, tzinfo=datetime.timezone.utc))
    assert result['status'] == 'ok'
    assert result['pruned'] == [snaps[0]]
    assert result['remote_pruned'] == [snaps[0]]


def test_restore_remote_requires_configuration(tmp_path):
    with pytest.raises(bh.BackupError) as error:
        bh.restore(tmp_path, {'from': 'remote', 'run': '20260101T000000Z'},
                   executor=bh.RecordingExecutor())
    assert error.value.code == 'config_invalid'


def test_config_merges_top_level_s3_into_target(tmp_path):
    fake = FakeRclone()
    config = make_config(tmp_path, fake, s3={'endpoint': 'http://127.0.0.1:9000',
                                             'bucket': 'backups',
                                             'path_style': True})
    merged = config.target_config()
    assert merged['endpoint'] == 'http://127.0.0.1:9000'
    assert merged['path_style'] is True


def test_remote_target_requires_encrypt_upload(tmp_path):
    fake = FakeRclone()
    with pytest.raises(bh.BackupError) as error:
        make_config(tmp_path, fake, encrypt_upload=False)
    assert 'encrypt_upload' in error.value.detail


def test_keep_remote_is_validated(tmp_path):
    fake = FakeRclone()
    with pytest.raises(bh.BackupError):
        make_config(tmp_path, fake, keep_remote={'keep_last': 1, 'min_runs': 2})


def test_transient_upload_failure_then_clean_restart(tmp_path):
    fake = FakeRclone(fail_matches='site-demophp.tar.zst', fail_times=2)
    config = make_config(tmp_path, fake)
    remote = make_remote(tmp_path, fake)
    first = run(config, remote, tmp_path)
    assert first['status'] == 'partial'
    assert not any(key.endswith('/manifest.json') for key in fake.objects)
    fake.fail_times = 0
    second = run(config, remote, tmp_path,
                 when=datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=5))
    assert second['status'] == 'succeeded', second
    assert any(key.endswith('/manifest.json') for key in fake.objects)
    assert second['snapshot'] != first['snapshot']


def test_run_endpoint_down_is_failed_not_succeeded(tmp_path):
    fake = FakeRclone(down=True)
    config = make_config(tmp_path, fake)
    remote = make_remote(tmp_path, fake)
    result = run(config, remote, tmp_path)
    assert result['status'] == 'failed'
    assert result['error_code'] == 'target_unwritable'
