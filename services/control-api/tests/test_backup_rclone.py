"""rclone transport contract, retries, checksums, redaction and dry-run.

The fake runner is an in-memory S3-shaped remote: it speaks the exact rclone
subcommands the target emits, so these tests exercise argv construction and the
recovery/verification logic without a network or a real rclone binary.
"""
import hashlib
import json
import os
from pathlib import Path

import pytest

from backup_targets.rclone import Completed, RcloneTarget, S3Target, redact


def sha(data):
    return hashlib.sha256(data).hexdigest()


class FakeRclone:
    def __init__(self, *, hashes=True, fail_matches=None, fail_times=0,
                 corrupt=False, error='connection reset by peer', missing_bucket=False,
                 down=False):
        self.objects = {}
        self.hashes = hashes
        self.fail_matches = fail_matches or ''
        self.fail_times = fail_times
        self.corrupt = corrupt
        self.error = error
        self.missing_bucket = missing_bucket
        self.down = down
        self.calls = []

    def __call__(self, argv):
        args = [item for item in argv if not str(item).startswith('--')]
        # Drop values that belong to global flags.
        cleaned = []
        skip = False
        for index, item in enumerate(argv):
            if skip:
                skip = False
                continue
            if item in ('--config', '--log-level', '--stats', '--bwlimit'):
                skip = True
                continue
            if str(item).startswith('--'):
                continue
            cleaned.append(item)
        args = cleaned[1:]  # binary
        self.calls.append(tuple(args))
        if not args:
            return Completed(1, b'', b'no command')
        command, rest = args[0], args[1:]
        if command == 'lsd':
            if self.down:
                return Completed(1, b'', b'connection refused')
            if self.missing_bucket:
                return Completed(1, b'', b'NoSuchBucket: bucket does not exist')
            return Completed(0, b'[]', b'')
        if command == 'mkdir':
            return Completed(0, b'', b'')
        if command == 'copyto':
            source, target = rest[0], rest[1]
            if self.fail_matches and self.fail_matches in target and self.fail_times > 0:
                self.fail_times -= 1
                return Completed(1, b'', self.error.encode())
            if source.startswith('minio:') or ':' in source.split('/')[0]:
                if source not in self.objects:
                    return Completed(3, b'', b'not found')
                payload = self.objects[source]
            else:
                payload = Path(source).read_bytes()
            if ':' not in target.split('/')[0]:
                Path(target).parent.mkdir(parents=True, exist_ok=True)
                Path(target).write_bytes(payload)
                return Completed(0, b'', b'')
            if self.corrupt and payload:
                payload = bytes([payload[0] ^ 0xFF]) + payload[1:]
            self.objects[target] = payload
            return Completed(0, b'', b'')
        if command == 'cat':
            target = rest[0]
            payload = self.objects.get(target)
            if payload is None:
                return Completed(3, b'', b'not found')
            return Completed(0, payload, b'')
        if command == 'deletefile':
            target = rest[0]
            if target not in self.objects:
                return Completed(3, b'', b'not found')
            del self.objects[target]
            return Completed(0, b'', b'')
        if command == 'rmdir':
            return Completed(0, b'', b'')
        if command == 'lsjson':
            if self.down:
                return Completed(1, b'', b'connection refused')
            if '--stat' in rest or '--stat' in argv:
                target = rest[-1]
                payload = self.objects.get(target)
                if payload is None:
                    return Completed(3, b'', b'not found')
                item = {'Name': target.rsplit('/', 1)[-1], 'Size': len(payload),
                        'IsDir': False, 'ModTime': '2026-01-01T00:00:00Z'}
                if self.hashes:
                    item['Hashes'] = {'SHA-256': sha(payload)}
                return Completed(0, json.dumps(item).encode(), b'')
            prefix = rest[-1]
            items = []
            for key, payload in sorted(self.objects.items()):
                if not key.startswith(prefix.rstrip('/') + '/'):
                    continue
                item = {'Path': key[len(prefix.rstrip('/')) + 1:], 'Size': len(payload),
                        'IsDir': False, 'ModTime': '2026-01-01T00:00:00Z'}
                if self.hashes:
                    item['Hashes'] = {'SHA-256': sha(payload)}
                items.append(item)
            return Completed(0, json.dumps(items).encode(), b'')
        return Completed(1, b'', b'unsupported command')


def target(tmp_path, **kwargs):
    config = tmp_path / 'rclone.conf'
    config.write_text('[minio]\ntype = s3\n')
    os.chmod(config, 0o600)
    payload = {'name': 's3', 'remote': 'minio', 'bucket': 'backups',
               'path': 'cloudpanel', 'config': str(config),
               'retry_delay': 0, 'retries': 3}
    payload.update(kwargs.pop('config_extra', {}))
    runner = kwargs.pop('runner', None) or FakeRclone(**kwargs)
    return RcloneTarget(payload, runner=runner, sleep=lambda _delay: None), runner


def test_put_get_stat_list_delete_roundtrip(tmp_path):
    remote, fake = target(tmp_path)
    remote.preflight()
    source = tmp_path / 'a.bin'
    source.write_bytes(b'artifact' * 100)
    digest = sha(source.read_bytes())
    remote.put(source, 'runs/20260101T000000Z/a.bin', sha256=digest)
    assert any(':backups/cloudpanel/20260101T000000Z/a.bin' in key for key in fake.objects)
    info = remote.stat('runs/20260101T000000Z/a.bin')
    assert info.bytes == source.stat().st_size and info.sha256 == digest
    copied = tmp_path / 'copied.bin'
    remote.get('runs/20260101T000000Z/a.bin', copied, sha256=digest)
    assert copied.read_bytes() == source.read_bytes()
    assert [item.key for item in remote.list('runs')] == ['runs/20260101T000000Z/a.bin']
    remote.delete('runs/20260101T000000Z/a.bin')
    assert remote.stat('runs/20260101T000000Z/a.bin') is None
    remote.delete('runs/20260101T000000Z/a.bin')


def test_remote_layout_is_base_run_artifact(tmp_path):
    remote, fake = target(tmp_path)
    source = tmp_path / 'a'
    source.write_bytes(b'x')
    remote.put(source, 'runs/20260202T030405Z/a', sha256=sha(b'x'))
    keys = list(fake.objects)
    assert len(keys) == 1
    assert keys[0].endswith(':backups/cloudpanel/20260202T030405Z/a')
    assert 'runs/' not in keys[0].split(':')[-1]


def test_path_traversal_is_rejected(tmp_path):
    remote, _fake = target(tmp_path)
    for key in ('../escape', '/absolute', 'runs//x', 'runs/./x', 'runs\\x'):
        with pytest.raises(Exception):
            remote.stat(key)


def test_local_hash_mismatch_is_rejected_before_upload(tmp_path):
    remote, fake = target(tmp_path)
    source = tmp_path / 'a'
    source.write_bytes(b'x')
    with pytest.raises(Exception) as error:
        remote.put(source, 'runs/20260101T000000Z/a', sha256='0' * 64)
    assert getattr(error.value, 'code', '') == 'sha256_mismatch'
    assert fake.objects == {}


def test_remote_hash_mismatch_is_detected_and_removed(tmp_path):
    remote, fake = target(tmp_path, corrupt=True, hashes=False)
    source = tmp_path / 'a'
    source.write_bytes(b'payload')
    with pytest.raises(Exception) as error:
        remote.put(source, 'runs/20260101T000000Z/a', sha256=sha(b'payload'))
    assert getattr(error.value, 'code', '') == 'sha256_mismatch'
    assert fake.objects == {}


def test_explicit_streaming_checksum_when_backend_has_no_sha256(tmp_path):
    remote, fake = target(tmp_path, hashes=False)
    source = tmp_path / 'a'
    source.write_bytes(b'payload' * 10)
    remote.put(source, 'runs/20260101T000000Z/a', sha256=sha(b'payload' * 10))
    assert remote.stat('runs/20260101T000000Z/a').sha256 is None
    assert 'cat' in [call[0] for call in fake.calls]


def test_retries_with_backoff_then_succeeds(tmp_path):
    delays = []
    remote, fake = target(tmp_path, fail_matches='a.bin', fail_times=2,
                          config_extra={'retries': 3, 'retry_delay': 0.01})
    remote.sleep = delays.append
    remote._preflight_done = True
    source = tmp_path / 'a.bin'
    source.write_bytes(b'data')
    remote.put(source, 'runs/20260101T000000Z/a.bin', sha256=sha(b'data'))
    assert len(delays) >= 2
    assert any('a.bin' in key for key in fake.objects)


def test_permanent_auth_error_is_not_retried(tmp_path):
    remote, fake = target(tmp_path, fail_matches='a.bin', fail_times=99,
                          error='AccessDenied: 403', config_extra={'retries': 5})
    remote._preflight_done = True
    source = tmp_path / 'a.bin'
    source.write_bytes(b'data')
    with pytest.raises(Exception) as error:
        remote.put(source, 'runs/20260101T000000Z/a.bin', sha256=sha(b'data'))
    assert getattr(error.value, 'code', '') in ('upload_failed', 'remote_auth_failed')


def test_missing_bucket_reports_remote_bucket_missing(tmp_path):
    remote, _fake = target(tmp_path, missing_bucket=True)
    with pytest.raises(Exception) as error:
        remote.preflight()
    assert getattr(error.value, 'code', '') == 'remote_bucket_missing'


def test_missing_config_fails_preflight(tmp_path):
    payload = {'name': 's3', 'remote': 'minio', 'bucket': 'b',
               'config': str(tmp_path / 'absent.conf')}
    remote = RcloneTarget(payload, runner=FakeRclone())
    with pytest.raises(Exception) as error:
        remote.preflight()
    assert getattr(error.value, 'code', '') == 'target_unwritable'


def test_dry_run_makes_no_remote_changes(tmp_path):
    remote, fake = target(tmp_path, config_extra={'dry_run': True})
    source = tmp_path / 'a'
    source.write_bytes(b'data')
    remote.put(source, 'runs/20260101T000000Z/a', sha256=sha(b'data'))
    assert fake.objects == {}
    with pytest.raises(Exception) as error:
        remote.get('runs/20260101T000000Z/a', tmp_path / 'out')
    assert getattr(error.value, 'code', '') == 'dry_run'


def test_secret_redaction_and_argv_hygiene(tmp_path):
    text = ('access_key_id=AKIA123 secret_access_key=s3cr3t password=hunter2 token=abc '
            'https://user:urlpass@example.net/path')
    cleaned = redact(text)
    assert 'urlpass' not in cleaned
    for secret in ('AKIA123', 's3cr3t', 'hunter2', 'abc'):
        assert secret not in cleaned
    remote, fake = target(tmp_path)
    source = tmp_path / 'a'
    source.write_bytes(b'x')
    remote.put(source, 'runs/20260101T000000Z/a', sha256=sha(b'x'))
    joined = ' '.join(' '.join(call) for call in fake.calls)
    assert 's3cr3t' not in joined and 'hunter2' not in joined and 'AKIA123' not in joined


def test_bandwidth_flag_is_passed(tmp_path):
    remote, fake = target(tmp_path, config_extra={'bandwidth': '10M'})
    remote._preflight_done = True
    source = tmp_path / 'a'
    source.write_bytes(b'x')
    remote.put(source, 'runs/20260101T000000Z/a', sha256=sha(b'x'))
    assert remote.bandwidth == '10M'
    # The fake strips flags; assert on the generated argv instead.
    argv = remote._argv('copyto', 'src', 'dst')
    assert '--bwlimit' in argv and '10M' in argv


def test_s3_target_alias_keeps_name_and_path_style(tmp_path):
    config = tmp_path / 'rclone.conf'
    config.write_text('[minio]\n')
    s3 = S3Target({'name': 's3', 'remote': 'minio', 'bucket': 'b',
                   'path_style': True, 'config': str(config)},
                  runner=FakeRclone())
    assert s3.name == 's3' and s3.path_style is True
    assert '--s3-force-path-style' in s3._argv('lsd', 'minio:b')


def test_endpoint_down_preflight_is_loud(tmp_path):
    remote, _fake = target(tmp_path, down=True, config_extra={'retries': 1})
    with pytest.raises(Exception) as error:
        remote.preflight()
    assert getattr(error.value, 'code', '') in ('target_unwritable', 'remote_unavailable')


def test_dead_endpoint_adds_bounded_connect_flags(tmp_path):
    remote, _fake = target(tmp_path, config_extra={
        'connect_timeout': 7, 'low_level_retries': 1, 'rclone_retries': 0})
    argv = remote._argv('lsjson', '--recursive', 'minio:b/cloudpanel')
    assert '--contimeout=7s' in argv
    assert '--low-level-retries=1' in argv
    assert '--retries=0' in argv
    # Single-token flags keep the subcommand parser unambiguous.
    assert not any(item == '--contimeout' for item in argv)


def test_endpoint_down_list_is_clear_error(tmp_path):
    remote, _fake = target(tmp_path, down=True, config_extra={'retries': 0})
    with pytest.raises(Exception) as error:
        list(remote.list('runs'))
    assert getattr(error.value, 'code', '') in ('remote_error', 'remote_unavailable',
                                                'target_unwritable')
