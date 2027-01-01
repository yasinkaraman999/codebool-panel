"""The documented offsite hook: config key, argv contract, best-effort failure."""
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import backup_helper as bh

BASE = {
    'schema': 1,
    'root': '/var/backups/cloudpanel',
    'target': {'name': 'local', 'root': '/var/backups/cloudpanel'},
    'retention': {},
    'guards': {},
    'artifacts': {},
    'alerts': {},
}


def write_config(tmp_path, **extra):
    import json
    path = tmp_path / 'backup.json'
    path.write_text(json.dumps(dict(BASE, **extra)))
    os.chmod(path, 0o600)
    return path


def hook(tmp_path, body, mode=0o755):
    path = tmp_path / 'hook.sh'
    path.write_text('#!/bin/sh\n' + body + '\n')
    os.chmod(path, mode)
    return path


def test_config_accepts_absolute_post_run_hook(tmp_path):
    path = write_config(tmp_path, post_run_hook='/usr/local/sbin/push-offsite')
    config = bh.load_config(str(path))
    assert config.post_run_hook == '/usr/local/sbin/push-offsite'


def test_config_rejects_relative_post_run_hook(tmp_path):
    path = write_config(tmp_path, post_run_hook='bin/hook')
    with pytest.raises(bh.BackupError) as error:
        bh.load_config(str(path))
    assert error.value.code == 'config_invalid'


def test_hook_receives_run_id_and_root_without_a_shell(tmp_path):
    marker = tmp_path / 'argv.txt'
    script = hook(tmp_path, 'printf "%s|%s" "$1" "$2" > ' + str(marker))
    config = bh.Config(dict(BASE, post_run_hook=str(script)))
    result = bh.run_post_hook(config, '20261119T190321Z', '/var/backups/cloudpanel')
    assert result['status'] == 'ok'
    assert marker.read_text() == '20261119T190321Z|/var/backups/cloudpanel'


def test_hook_failure_is_reported_not_raised(tmp_path):
    script = hook(tmp_path, 'echo "target unreachable" >&2; exit 7')
    config = bh.Config(dict(BASE, post_run_hook=str(script)))
    result = bh.run_post_hook(config, '20261119T190321Z', '/var/backups/cloudpanel')
    assert result['status'] == 'failed'
    assert 'target unreachable' in result['detail']


def test_hook_rejects_group_writable_and_non_executable(tmp_path):
    writable = hook(tmp_path, 'exit 0', mode=0o777)
    config = bh.Config(dict(BASE, post_run_hook=str(writable)))
    assert bh.run_post_hook(config, 'r', '/r')['status'] == 'failed'

    plain = hook(tmp_path, 'exit 0', mode=0o644)
    config = bh.Config(dict(BASE, post_run_hook=str(plain)))
    assert bh.run_post_hook(config, 'r', '/r')['status'] == 'failed'


def test_no_hook_configured_is_a_noop():
    assert bh.run_post_hook(bh.Config(dict(BASE)), 'r', '/r') is None


def test_verify_records_result_without_explicit_config(tmp_path, monkeypatch):
    """`verify` with empty stdin still records on the host config (timer path)."""
    import io

    path = write_config(tmp_path)
    calls = []

    class FakeState:
        def __init__(self, executor):
            pass

        def mark_verified(self, run_id, detail, failed):
            calls.append((run_id, detail, failed))

    monkeypatch.setattr(bh, 'CONFIG_DEFAULT', path)
    monkeypatch.setattr(bh, 'PgState', FakeState)
    monkeypatch.setattr(bh, 'verify_run', lambda run_dir, **kwargs: {'status': 'ok', 'errors': []})
    monkeypatch.setattr(bh, 'resolve_run', lambda root, run='latest': tmp_path)
    monkeypatch.setattr(bh, 'read_manifest', lambda run_dir: {'run_id': 'run-1'})

    rc = bh.main(['verify'], stdin=io.StringIO('{}'))
    assert rc == 0
    assert calls == [('run-1', 'ok', False)]
