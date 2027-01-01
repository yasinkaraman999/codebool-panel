"""At-rest backup encryption: config gate, manifest metadata, decrypt path."""
import json
import os
import stat
from pathlib import Path

import pytest

import backup_helper as bh
from backup_util import manifest_of, run, write_config, write_tree


def encrypted_config(tmp_path, mode=0o600, key_bytes=b'k' * 64, path='/key'):
    source = write_tree(tmp_path / 'src')
    config_path = write_config(tmp_path, source_root=source)
    key = Path(tmp_path) / 'backup.key'
    key.write_bytes(key_bytes)
    os.chmod(key, mode)
    payload = json.loads(config_path.read_text())
    payload['encrypt'] = True
    payload['encrypt_key'] = str(key) if path == '/key' else path
    config_path.write_text(json.dumps(payload))
    os.chmod(config_path, 0o600)
    return bh.load_config(config_path), key


def test_encryption_requires_an_absolute_key(tmp_path):
    source = write_tree(tmp_path / 'src')
    path = write_config(tmp_path, source_root=source)
    payload = json.loads(path.read_text())
    payload['encrypt'] = True
    payload['encrypt_key'] = 'relative.key'
    path.write_text(json.dumps(payload))
    os.chmod(path, 0o600)
    with pytest.raises(bh.BackupError) as error:
        bh.load_config(path)
    assert error.value.code == 'config_invalid'


def test_encryption_key_must_be_root_private(tmp_path):
    config, _ = encrypted_config(tmp_path, mode=0o644)
    with pytest.raises(bh.BackupError) as error:
        bh.encryption_material(config)
    assert '0600' in error.value.detail


def test_encryption_manifest_and_verify(tmp_path):
    config, key = encrypted_config(tmp_path)
    executor = bh.RecordingExecutor()
    result = run(tmp_path, config, executor=executor)
    assert result['status'] == 'succeeded', result
    manifest = manifest_of(result)
    assert manifest['encryption']['enabled'] is True
    assert manifest['encryption']['cipher'] == bh.ENCRYPTION_CIPHER
    assert manifest['encryption']['key_id'].startswith('sha256:')
    assert manifest['encryption']['key_file'] == str(key)
    for item in manifest['artifacts']:
        if item['status'] == 'ok':
            assert item['encryption']['key_id'] == manifest['encryption']['key_id']
    run_dir = Path(result['path'])
    assert bh.verify_run(run_dir, executor=bh.RecordingExecutor())['status'] == 'ok'
    # Stored bytes are ciphertext, never the compressed plaintext.
    assert (run_dir / 'site-demophp.tar.zst').read_bytes().startswith(b'ENC:')
    assert any(call[0] == 'encrypt' for call in executor.calls)


def test_real_openssl_round_trip(tmp_path):
    source = tmp_path / 'plain.bin'
    source.write_bytes(os.urandom(4096))
    key = tmp_path / 'backup.key'
    key.write_bytes((b'0123456789abcdef' * 4) + b'\n')
    os.chmod(key, 0o600)
    executor = bh.SystemExecutor()
    cipher = tmp_path / 'cipher.bin'
    plain = tmp_path / 'round.bin'
    assert executor.encrypt(source, cipher, key).returncode == 0
    assert cipher.read_bytes() != source.read_bytes()
    assert executor.decrypt(cipher, plain, key).returncode == 0
    assert plain.read_bytes() == source.read_bytes()


def test_manifest_keyed_mac_is_written_and_checked(tmp_path):
    config, key = encrypted_config(tmp_path)
    result = run(tmp_path, config, executor=bh.RecordingExecutor())
    assert result['status'] == 'succeeded', result
    run_dir = Path(result['path'])
    assert (run_dir / 'manifest.json.hmac').is_file()
    assert bh.read_manifest(run_dir)['encryption']['cipher'] == bh.ENCRYPTION_CIPHER
    # A forged hash-only manifest no longer verifies once the MAC is present.
    (run_dir / 'manifest.json.hmac').write_text('0' * 64 + '  manifest.json\n')
    with pytest.raises(bh.BackupError) as error:
        bh.read_manifest(run_dir)
    assert error.value.code == 'verify_failed'


def test_gcm_round_trip_and_tamper_detection(tmp_path):
    key = tmp_path / 'backup.key'
    key.write_bytes(os.urandom(48))
    os.chmod(key, 0o600)
    source = tmp_path / 'plain.bin'
    source.write_bytes(os.urandom(8192))
    executor = bh.SystemExecutor()
    cipher = tmp_path / 'cipher.bin'
    plain = tmp_path / 'round.bin'
    assert executor.encrypt(source, cipher, key).returncode == 0
    blob = cipher.read_bytes()
    assert blob.startswith(bh.GCM_MAGIC)
    assert executor.decrypt(cipher, plain, key, bh.ENCRYPTION_CIPHER).returncode == 0
    assert plain.read_bytes() == source.read_bytes()
    # Flip one ciphertext byte: AEAD must refuse to emit plaintext.
    tampered = tmp_path / 'tampered.bin'
    bad = bytearray(blob)
    bad[-1] ^= 0x01
    tampered.write_bytes(bytes(bad))
    assert executor.decrypt(tampered, tmp_path / 'nope.bin', key, bh.ENCRYPTION_CIPHER).returncode != 0


def test_legacy_cbc_artifact_still_decrypts(tmp_path):
    key = tmp_path / 'backup.key'
    key.write_bytes((b'legacy-key-material' * 3)[:40])
    os.chmod(key, 0o600)
    source = tmp_path / 'plain.bin'
    source.write_bytes(os.urandom(2048))
    legacy = tmp_path / 'legacy.enc'
    executor = bh.SystemExecutor()
    result = executor.capture([bh.OPENSSL, 'enc', '-aes-256-cbc', '-pbkdf2',
                               '-iter', bh.ENCRYPTION_ITERATIONS, '-md', 'sha256',
                               '-salt', '-in', str(source), '-out', str(legacy),
                               '-pass', 'file:' + str(key)])
    assert result.returncode == 0
    manifest = {'encryption': {'key_file': str(key)}}
    item = {'name': 'legacy.tar.zst',
            'encryption': {'cipher': bh.LEGACY_CIPHERS[0], 'key_id': 'sha256:legacy'}}
    out = bh._decrypt_artifact(executor, manifest, item, legacy, tmp_path)
    assert out.read_bytes() == source.read_bytes()
