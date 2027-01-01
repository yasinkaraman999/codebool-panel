"""Target contract plus local atomicity and traversal rejection."""
import os
from pathlib import Path

import pytest

from backup_targets import FtpTarget, GdriveTarget, LocalTarget, S3Target, TargetError, make_target
from backup_targets.base import normalize_key, sha256_file


def target(tmp_path):
    root = tmp_path / 'root'
    root.mkdir()
    return LocalTarget({'name': 'local', 'root': str(root)})


def test_put_stat_get_list_delete_roundtrip(tmp_path):
    local = target(tmp_path)
    local.preflight()
    source = tmp_path / 'artifact.bin'
    source.write_bytes(b'payload' * 100)
    digest = sha256_file(source)
    local.put(source, 'runs/20260101T000000Z/a.bin', sha256=digest)
    stat = local.stat('runs/20260101T000000Z/a.bin')
    assert stat.bytes == len(b'payload' * 100) and stat.sha256 == digest
    copied = tmp_path / 'copied.bin'
    local.get('runs/20260101T000000Z/a.bin', copied, sha256=digest)
    assert copied.read_bytes() == source.read_bytes()
    assert [item.key for item in local.list('runs')] == ['runs/20260101T000000Z/a.bin']
    local.delete('runs/20260101T000000Z/a.bin')
    assert local.stat('runs/20260101T000000Z/a.bin') is None
    local.delete('runs/20260101T000000Z/a.bin')  # idempotent


def test_put_rejects_hash_mismatch(tmp_path):
    local = target(tmp_path)
    source = tmp_path / 'a'
    source.write_bytes(b'x')
    with pytest.raises(TargetError) as error:
        local.put(source, 'runs/20260101T000000Z/a', sha256='0' * 64)
    assert error.value.code == 'sha256_mismatch'
    assert not (local.root / 'runs/20260101T000000Z/a').exists()


@pytest.mark.parametrize('key', ['../escape', '/absolute', 'runs//x', 'runs/./x', 'runs\\x', 'runs/x\x00'])
def test_traversal_keys_are_rejected(tmp_path, key):
    local = target(tmp_path)
    with pytest.raises(TargetError):
        local.stat(key)
    with pytest.raises(TargetError):
        normalize_key(key)


def test_delete_refuses_directory_without_manifest(tmp_path):
    local = target(tmp_path)
    rogue = local.root / 'runs' / '20260101T000000Z'
    rogue.mkdir(parents=True)
    with pytest.raises(TargetError) as error:
        local.delete('runs/20260101T000000Z')
    assert error.value.code == 'unsafe_delete'


def test_delete_run_requires_manifest(tmp_path):
    local = target(tmp_path)
    run = local.root / 'runs' / '20260101T000000Z'
    run.mkdir(parents=True)
    with pytest.raises(TargetError):
        local.delete_run('20260101T000000Z')
    (run / 'manifest.json').write_text('{}')
    local.delete_run('20260101T000000Z')
    assert not run.exists()

def test_make_target_selects_by_name():
    with pytest.raises(TargetError):
        make_target({'name': 'unknown'})
    from backup_targets import RcloneTarget
    target = make_target({'name': 's3', 'remote': 'minio', 'bucket': 'b'})
    assert isinstance(target, S3Target) and target.name == 's3'
    assert isinstance(make_target({'name': 'rclone', 'remote': 'sftp'}), RcloneTarget)


def test_ftp_and_gdrive_remain_stubs_until_enabled():
    for factory, config in [
        (FtpTarget, {'name': 'ftp', 'host': 'h', 'path': '/b',
                     'user_file': '/u', 'password_file': '/p'}),
        (GdriveTarget, {'name': 'gdrive', 'rclone_remote': 'r',
                        'folder_id': 'f', 'token_file': '/t'}),
    ]:
        with pytest.raises(TargetError) as error:
            factory(config)
        assert error.value.code == 'not_implemented'
