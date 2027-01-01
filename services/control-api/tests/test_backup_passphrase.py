"""Optional, passphrase-derived backup encryption (default off, 2026-11-25)."""
import json
import os
from pathlib import Path

import pytest

import backup_helper as bh
from backup_util import manifest_of, run, write_config, write_tree

PASS = 'dogru-at-pil-zimba'


@pytest.fixture
def host(tmp_path, monkeypatch):
    source = write_tree(tmp_path / 'src')
    config_path = write_config(tmp_path, source_root=source)
    os.chmod(config_path, 0o600)
    key_dir = tmp_path / 'backup-keys'
    monkeypatch.setattr(bh, 'KEY_DIR', key_dir)
    monkeypatch.setattr(bh, 'SCRYPT_N', 2 ** 14)  # fast in tests, same code path
    return config_path, key_dir


def test_default_config_is_unencrypted():
    example = json.loads((Path(__file__).resolve().parents[3] / 'ops' / 'backup.example.json').read_text())
    assert example['encrypt'] is False
    assert 'encrypt_key' not in example


def test_enable_with_passphrase_derives_a_key_and_never_stores_the_passphrase(host):
    config_path, key_dir = host
    status = bh.encryption_set({'enabled': True, 'passphrase': PASS}, config_path, key_dir)
    assert status['enabled'] is True and status['passphrase'] is True and status['key_present']
    raw = json.loads(config_path.read_text())
    assert raw['encrypt'] is True and raw['encrypt_kdf']['algorithm'] == 'scrypt'
    key_file = Path(raw['encrypt_key'])
    assert key_file.parent == key_dir and oct(key_file.stat().st_mode & 0o777) == '0o600'
    assert len(key_file.read_bytes()) == 64
    assert PASS not in config_path.read_text() and PASS.encode() not in key_file.read_bytes()
    assert status['key_id'] == bh.key_id_for(key_file.read_bytes())


def test_short_passphrase_is_refused(host):
    config_path, key_dir = host
    with pytest.raises(bh.BackupError) as error:
        bh.encryption_set({'enabled': True, 'passphrase': 'short'}, config_path, key_dir)
    assert error.value.code == 'invalid_input'
    assert json.loads(config_path.read_text()).get('encrypt') is not True


def test_disable_keeps_key_for_older_runs_and_reenable_reuses_it(host):
    config_path, key_dir = host
    on = bh.encryption_set({'enabled': True, 'passphrase': PASS}, config_path, key_dir)
    off = bh.encryption_set({'enabled': False}, config_path, key_dir)
    assert off['enabled'] is False and off['key_present'] is True
    again = bh.encryption_set({'enabled': True}, config_path, key_dir)
    assert again['enabled'] is True and again['key_id'] == on['key_id']


def test_passphrase_change_keeps_the_old_key_file(host):
    config_path, key_dir = host
    first = bh.encryption_set({'enabled': True, 'passphrase': PASS}, config_path, key_dir)
    second = bh.encryption_set({'enabled': True, 'passphrase': PASS + '-yeni'}, config_path, key_dir)
    assert first['key_id'] != second['key_id']
    assert len(list(key_dir.glob('*.key'))) == 2


def test_enable_without_key_requires_passphrase(host):
    config_path, key_dir = host
    with pytest.raises(bh.BackupError) as error:
        bh.encryption_set({'enabled': True}, config_path, key_dir)
    assert 'passphrase' in error.value.detail


def test_remote_target_cannot_be_unencrypted(host):
    config_path, key_dir = host
    bh.encryption_set({'enabled': True, 'passphrase': PASS}, config_path, key_dir)
    raw = json.loads(config_path.read_text())
    raw['target'] = {'name': 'rclone', 'remote': 'r', 'path': 'p'}
    config_path.write_text(json.dumps(raw))
    with pytest.raises(bh.BackupError) as error:
        bh.encryption_set({'enabled': False}, config_path, key_dir)
    assert 'remote' in error.value.detail


def test_run_records_kdf_and_new_host_restores_key_from_passphrase(host, tmp_path):
    config_path, key_dir = host
    bh.encryption_set({'enabled': True, 'passphrase': PASS}, config_path, key_dir)
    config = bh.load_config(config_path)
    result = run(tmp_path, config, executor=bh.RecordingExecutor())
    assert result['status'] == 'succeeded', result
    manifest = manifest_of(result)
    kdf = manifest['encryption']['kdf']
    assert kdf['algorithm'] == 'scrypt' and 'key_id' not in kdf
    root = Path(result['path']).parent.parent
    key_file = Path(manifest['encryption']['key_file'])
    original = key_file.read_bytes()
    key_file.unlink()  # the "new host" has no key
    with pytest.raises(bh.BackupError) as wrong:
        bh.key_restore({'passphrase': 'yanlis-parola-123', 'run': 'latest'}, root, key_dir)
    assert 'does not match' in wrong.value.detail
    assert not key_file.exists()
    restored = bh.key_restore({'passphrase': PASS, 'run': 'latest'}, root, key_dir)
    assert restored['restored'] is True and key_file.read_bytes() == original
    assert bh.verify_run(Path(result['path']), executor=bh.RecordingExecutor())['status'] == 'ok'
