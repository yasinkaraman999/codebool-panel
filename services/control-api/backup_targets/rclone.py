"""rclone-backed transport for every remote backend (S3/MinIO, SFTP, FTP, GDrive).

One static rclone binary keeps the helper independent of provider SDKs: the
operator describes the remote once in a root-owned 0600 rclone.conf and this
class only ever passes the config *path* plus relative object keys. Credentials
therefore never reach argv, the manifest, the control API or a log line.

Remote layout is ``<remote>:<bucket>/<base>/<run>/<artifact>`` where ``<run>``
is the helper snapshot (``20260101T000000Z``). Internal keys stay the reviewed
``runs/<run>/<artifact>`` form, so local and remote code paths share one
contract.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from .base import (
    RemoteObject,
    TargetError,
    normalize_key,
    sha256_file,
)

DEFAULT_BIN = '/usr/local/bin/rclone'
DEFAULT_CONFIG = '/etc/cloudpanel-control/rclone.conf'
DEFAULT_PATH = 'cloudpanel'
CHUNK = 1024 * 1024
REMOTE_RE = re.compile(r'\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z')
SAFE_PATH_RE = re.compile(r'\A[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\Z')
BWLIMIT_RE = re.compile(r'\A\d+(?:\.\d+)?[KMGTP]?(?::\d+(?:\.\d+)?[KMGTP]?)?\Z')

# Errors that may succeed on a retry. Auth, missing bucket and invalid keys are
# permanent: retrying them only delays the operator alert.
TRANSIENT_RE = re.compile(
    r'(timeout|timed out|connection|temporar|try again|broken pipe|'
    r'unexpected eof|slowdown|network|reset by peer|50[0234]|i/o error)', re.I)
NOT_FOUND_RE = re.compile(r'(not found|does not exist|no such file|nosuchbucket|no such bucket)', re.I)
AUTH_RE = re.compile(r'(access denied|invalidaccesskeyid|signaturedoesnotmatch|forbidden|401|403)', re.I)
BUCKET_RE = re.compile(r'(nosuchbucket|no such bucket|bucket.*not.*exist)', re.I)
SENSITIVE_RE = re.compile(
    r'(?i)(secret[_-]?key|access[_-]?key(?:[_-]?id)?|password|passwd|token|'
    r'authorization|private[_-]?key)(\s*[=:]\s*)[^\s,;]+')


class Completed:
    def __init__(self, returncode, stdout=b'', stderr=b''):
        self.returncode = returncode
        self.stdout = stdout or b''
        self.stderr = stderr or b''


def redact(value):
    """Remove credential-looking key/value pairs without hiding whole errors."""
    text = str(value or '')
    text = SENSITIVE_RE.sub(lambda match: match.group(1) + match.group(2) + '<redacted>', text)
    text = re.sub(r'(://)[^/@\s]+@', r'\1<redacted>@', text)
    text = re.sub(r'[\x00-\x1f\x7f]+', ' ', text)
    return text.strip()[:300]


class RcloneTarget:
    name = 'rclone'

    def __init__(self, config, *, runner=None, sleep=time.sleep):
        config = dict(config or {})
        self.remote = str(config.get('remote') or config.get('rclone_remote') or 's3')
        if not REMOTE_RE.match(self.remote):
            raise TargetError('invalid_target', 'rclone remote name is invalid')
        self.bucket = str(config.get('bucket') or '').strip('/')
        if self.bucket and not SAFE_PATH_RE.match(self.bucket):
            raise TargetError('invalid_target', 'rclone bucket/path is invalid')
        base = str(config.get('path') or DEFAULT_PATH).strip('/')
        if base and not SAFE_PATH_RE.match(base):
            raise TargetError('invalid_target', 'rclone path must be relative and safe')
        self.path = base
        self.config_path = Path(str(config.get('config') or DEFAULT_CONFIG))
        self.binary = str(config.get('rclone_bin') or DEFAULT_BIN)
        self.bandwidth = str(config.get('bandwidth') or '')
        if self.bandwidth and not BWLIMIT_RE.match(self.bandwidth):
            raise TargetError('invalid_target', 'rclone bandwidth must look like 10M or 1M:2M')
        self.path_style = bool(config.get('path_style', False))
        self.transfers = int(config.get('transfers', 2) or 2)
        self.retries = int(config.get('retries', 4) or 0)
        self.retry_delay = float(config.get('retry_delay', 1) or 0)
        self.timeout = int(config.get('timeout', 3600) or 3600)
        # Bound a dead endpoint: without these rclone's own retry ladder can
        # stall a remote browse for minutes when the server is stopped. The
        # Python `_retry` wrapper still retries transient failures.
        self.connect_timeout = max(int(config.get('connect_timeout', 10)), 1)
        self.low_level_retries = max(int(config.get('low_level_retries', 2)), 0)
        self.rclone_retries = max(int(config.get('rclone_retries', 1)), 0)
        self.verify_upload = bool(config.get('verify_upload', config.get('verify_remote_after_upload', True)))
        self.dry_run = bool(config.get('dry_run', False))
        self.runner = runner
        self.sleep = sleep
        self.calls = []
        self._preflight_done = False

    # -- path mapping ------------------------------------------------------
    def _remote(self, relative=''):
        relative = relative.strip('/')
        parts = [part for part in (self.bucket, self.path, relative) if part]
        return '%s:%s' % (self.remote, '/'.join(parts))

    def _remote_key(self, key):
        normalize_key(key)
        # `runs/<snapshot>/<file>` is the helper's reviewed key. The remote
        # drops the extra `runs/` level so the layout is the documented
        # `<base>/<run_id>/<artifact>`.
        relative = key[5:] if key.startswith('runs/') else key
        return self._remote(relative)

    def _remote_prefix(self, prefix):
        prefix = (prefix or '').strip('/')
        if prefix in ('', 'runs'):
            return self._remote('')
        if prefix.startswith('runs/'):
            return self._remote(prefix[5:])
        return self._remote(prefix)

    # -- process boundary --------------------------------------------------
    def _argv(self, *args):
        argv = [self.binary, '--config', str(self.config_path), '--log-level', 'ERROR',
                '--stats', '0',
                '--contimeout=%ds' % max(self.connect_timeout, 1),
                '--low-level-retries=%d' % max(self.low_level_retries, 0),
                '--retries=%d' % max(self.rclone_retries, 0)]
        if self.bandwidth:
            argv.extend(['--bwlimit', self.bandwidth])
        if self.path_style:
            argv.append('--s3-force-path-style')
        argv.extend(args)
        return argv

    def _env(self):
        return {'PATH': os.environ.get('PATH') or '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                'HOME': '/root', 'LANG': 'C.UTF-8', 'RCLONE_CONFIG': str(self.config_path)}

    def _exec(self, args, *, stdin=None, timeout=None):
        argv = self._argv(*args)
        self.calls.append(tuple(args))
        if self.runner is not None:
            return self.runner(argv)
        try:
            completed = subprocess.run(argv, input=stdin, capture_output=True,
                                       timeout=timeout or self.timeout, check=False,
                                       env=self._env())
        except FileNotFoundError:
            return Completed(127, b'', b'rclone binary is missing')
        except subprocess.TimeoutExpired:
            return Completed(124, b'', b'rclone timed out')
        return Completed(completed.returncode, completed.stdout, completed.stderr)

    def _error(self, result, code='remote_error'):
        detail = redact(result.stderr.decode('utf-8', 'replace') or result.stdout.decode('utf-8', 'replace'))
        if BUCKET_RE.search(detail):
            return TargetError('remote_bucket_missing', detail or 'remote bucket is missing')
        if AUTH_RE.search(detail):
            return TargetError('remote_auth_failed', detail or 'remote rejected the credentials')
        if NOT_FOUND_RE.search(detail):
            return TargetError('not_found', detail or 'remote object not found')
        return TargetError(code, detail or 'rclone exited %d' % result.returncode)

    def _checked(self, args, *, code='remote_error'):
        result = self._exec(args)
        if result.returncode:
            raise self._error(result, code)
        return result

    def _retry(self, action, *, code='remote_error'):
        delay = self.retry_delay
        attempts = self.retries + 1
        for attempt in range(attempts):
            try:
                return action()
            except TargetError as error:
                permanent = error.code in {
                    'not_found', 'remote_auth_failed', 'remote_bucket_missing',
                    'sha256_mismatch', 'invalid_key', 'missing_source', 'invalid_target',
                    'verify_failed', 'dry_run'}
                transient = bool(TRANSIENT_RE.search(error.detail or ''))
                if permanent or attempt == attempts - 1 or (not transient and attempt >= 1):
                    raise
            except (OSError, ValueError) as error:
                if attempt == attempts - 1:
                    raise TargetError(code, redact(error)) from None
            if delay:
                self.sleep(delay)
            delay = min(max(delay * 2, 0.5), 30.0)
        raise TargetError(code, 'retries exhausted')

    # -- preconditions -----------------------------------------------------
    def preflight(self):
        if self.dry_run:
            return
        if not self.config_path.is_file():
            raise TargetError('target_unwritable', 'rclone config is missing')
        if not os.access(self.config_path, os.R_OK):
            raise TargetError('target_unwritable', 'rclone config is not readable')
        if self._preflight_done:
            return
        # Bucket existence is checked without mkdir: `rclone mkdir` on S3
        # creates a missing bucket, which would hide a wrong bucket name.
        if self.bucket:
            result = self._exec(['lsd', '%s:%s' % (self.remote, self.bucket)])
            if result.returncode:
                error = self._error(result, 'target_unwritable')
                if error.code == 'not_found':
                    raise TargetError('remote_bucket_missing',
                                      'remote bucket or base path is missing') from None
                raise error
        self._retry(lambda: self._checked(['mkdir', self._remote('')], code='target_unwritable'))
        # Prove write access with a short-lived probe object.
        fd, probe = tempfile.mkstemp(prefix='.rclone-probe-')
        try:
            os.close(fd)
            target = self._remote('.probe-%d' % os.getpid())
            self._retry(lambda: self._checked(['copyto', probe, target], code='target_unwritable'))
            self._retry(lambda: self._checked(['deletefile', target], code='target_unwritable'))
        finally:
            Path(probe).unlink(missing_ok=True)
        self._preflight_done = True

    # -- object operations -------------------------------------------------
    def put(self, local, key, *, sha256):
        source = Path(local)
        if not source.is_file():
            raise TargetError('missing_source', 'artifact source disappeared')
        normalize_key(key)
        digest = sha256_file(source)
        if digest != sha256:
            raise TargetError('sha256_mismatch', 'artifact changed before upload')
        if self.dry_run:
            self.calls.append(('dry-run-put', key, digest))
            return
        self.preflight()
        self._retry(lambda: self._checked(['copyto', str(source), self._remote_key(key)],
                                          code='upload_failed'))
        if self.verify_upload:
            self._verify_remote(key, sha256, source.stat().st_size)

    def _verify_remote(self, key, sha256, size):
        info = self.stat(key)
        if info is None:
            raise TargetError('verify_failed', 'uploaded object is not visible')
        if info.bytes != size:
            self._discard(key)
            raise TargetError('verify_failed', 'remote size does not match')
        if info.sha256 and info.sha256.lower() == sha256.lower():
            return
        actual = self._stream_sha256(self._remote_key(key))
        if actual != sha256:
            self._discard(key)
            raise TargetError('sha256_mismatch', 'remote checksum does not match')

    def _discard(self, key):
        try:
            self.delete(key)
        except TargetError:
            pass

    def _stream_sha256(self, remote):
        argv = self._argv('cat', remote)
        if self.runner is not None:
            result = self.runner(argv)
            if result.returncode:
                raise self._error(result, 'verify_failed')
            return hashlib.sha256(result.stdout).hexdigest()
        digest = hashlib.sha256()
        try:
            process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       env=self._env())
        except FileNotFoundError:
            raise TargetError('verify_failed', 'rclone binary is missing') from None
        try:
            while True:
                block = process.stdout.read(CHUNK)
                if not block:
                    break
                digest.update(block)
            stderr = process.stderr.read()
            returncode = process.wait(timeout=30)
        finally:
            for stream in (process.stdout, process.stderr):
                try:
                    stream.close()
                except OSError:
                    pass
        if returncode:
            raise TargetError('verify_failed', redact(stderr.decode('utf-8', 'replace')))
        return digest.hexdigest()

    def get(self, key, dest, *, sha256=None):
        normalize_key(key)
        if self.dry_run:
            raise TargetError('dry_run', 'refusing to download in dry-run mode')
        destination = Path(dest)
        destination.parent.mkdir(parents=True, exist_ok=True)
        part = destination.with_name(destination.name + '.part')
        part.unlink(missing_ok=True)
        try:
            self._retry(lambda: self._checked(['copyto', self._remote_key(key), str(part)],
                                              code='download_failed'))
            if not part.is_file():
                raise TargetError('not_found', 'download produced no file')
            if sha256 is not None and sha256_file(part) != sha256:
                raise TargetError('sha256_mismatch', 'downloaded object hash does not match')
            os.replace(part, destination)
        except BaseException:
            part.unlink(missing_ok=True)
            raise

    def stat(self, key):
        normalize_key(key)
        if self.dry_run:
            return None
        result = self._exec(['lsjson', '--stat', '--hash', self._remote_key(key)])
        if result.returncode:
            error = self._error(result)
            if error.code == 'not_found':
                return None
            raise error
        return self._parse(result.stdout, key)

    def _parse(self, payload, key):
        try:
            item = json.loads(payload.decode('utf-8') or '{}')
        except ValueError:
            raise TargetError('remote_error', 'rclone returned unreadable metadata') from None
        if not item or item.get('IsDir'):
            return None
        hashes = item.get('Hashes') or {}
        sha = hashes.get('SHA-256') or hashes.get('sha256') or hashes.get('Sha256')
        return RemoteObject(key, int(item.get('Size') or 0),
                            (sha or None) and str(sha).lower(), item.get('ModTime'))

    def list(self, prefix=''):
        if prefix:
            normalize_key(prefix.rstrip('/'))
        result = self._exec(['lsjson', '--recursive', '--files-only', '--hash',
                             self._remote_prefix(prefix)])
        if result.returncode:
            error = self._error(result)
            if error.code == 'not_found':
                return
            raise error
        try:
            items = json.loads(result.stdout.decode('utf-8') or '[]')
        except ValueError:
            raise TargetError('remote_error', 'rclone returned unreadable listing') from None
        for item in items:
            name = str(item.get('Path') or '').replace('\\', '/').lstrip('/')
            if not name:
                continue
            stem = (prefix or '').strip('/')
            if stem in ('', 'runs'):
                key = 'runs/' + name
            elif stem.startswith('runs/'):
                key = stem + '/' + name
            else:
                key = name
            hashes = item.get('Hashes') or {}
            sha = hashes.get('SHA-256') or hashes.get('sha256') or hashes.get('Sha256')
            yield RemoteObject(key, int(item.get('Size') or 0),
                               (sha or None) and str(sha).lower(), item.get('ModTime'))

    def delete(self, key):
        normalize_key(key)
        if self.dry_run:
            self.calls.append(('dry-run-delete', key))
            return
        result = self._exec(['deletefile', self._remote_key(key)])
        if result.returncode:
            error = self._error(result)
            if error.code == 'not_found':
                return
            raise error

    def delete_run(self, snapshot):
        if not snapshot or '/' in snapshot or snapshot in ('.', '..'):
            raise TargetError('invalid_key', 'invalid run identifier')
        for entry in list(self.list('runs/' + snapshot)):
            self.delete(entry.key)
        if not self.dry_run:
            # Remove now-empty run prefix; rclone tolerates an already-empty dir.
            self._exec(['rmdir', self._remote(snapshot)])


class S3Target(RcloneTarget):
    """S3/MinIO via rclone. `provider` stays s3; the remote is rclone.conf."""

    name = 's3'

    def __init__(self, config, **kwargs):
        config = dict(config or {})
        config.setdefault('remote', config.get('rclone_remote') or 's3')
        config.setdefault('path', config.get('path') or DEFAULT_PATH)
        super().__init__(config, **kwargs)
        self.path_style = bool(config.get('path_style', False))
