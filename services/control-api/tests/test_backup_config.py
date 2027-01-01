"""Configuration boundary: unknown keys, mode/owner, retention and encryption."""
import json
import os
from pathlib import Path

import pytest

import backup_helper as bh
from backup_util import write_config


def test_config_rejects_unknown_keys(tmp_path):
    path = write_config(tmp_path)
    payload = json.loads(path.read_text())
    payload['surprise'] = True
    path.write_text(json.dumps(payload))
    os.chmod(path, 0o600)
    with pytest.raises(bh.BackupError) as error:
        bh.load_config(path)
    assert error.value.code == 'config_invalid'


def test_config_refuses_world_readable_file(tmp_path):
    path = write_config(tmp_path)
    os.chmod(path, 0o644)
    with pytest.raises(bh.BackupError):
        bh.load_config(path)
    # The same file is readable when the caller explicitly drops the secure check.
    assert bh.load_config(path, secure=False).schema == 1


def test_config_rejects_remote_target_without_encryption(tmp_path):
    path = write_config(tmp_path, target={
        'name': 's3', 'bucket': 'b', 'region': 'r',
        'access_key_file': '/tmp/key', 'secret_key_file': '/tmp/secret'})
    with pytest.raises(bh.BackupError) as error:
        bh.load_config(path)
    assert 'encrypt' in error.value.detail


def test_config_rejects_bad_retention_bounds(tmp_path):
    path = write_config(tmp_path, retention={'daily': 7, 'weekly': 4, 'monthly': 3,
                                             'keep_last': 1, 'min_runs': 2})
    with pytest.raises(bh.BackupError):
        bh.load_config(path)


def test_config_rejects_non_boolean_artifacts(tmp_path):
    path = write_config(tmp_path, artifacts={'sites': 'yes'})
    with pytest.raises(bh.BackupError):
        bh.load_config(path)


def test_default_config_builds_local_target(tmp_path):
    config = write_config(tmp_path)
    loaded = bh.load_config(config)
    assert loaded.target_name == 'local'
    assert loaded.artifact_enabled('sites') is True
    assert loaded.artifact_enabled('mariadb') is False
