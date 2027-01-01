"""Local filesystem target. Root is created by the deploy script as 0700 root."""
from __future__ import annotations

import datetime
import hashlib
import os
import shutil
import stat
from pathlib import Path

from .base import (
    PathTraversal,
    RemoteObject,
    TargetError,
    fsync_directory,
    normalize_key,
    sha256_file,
    within,
)

CHUNK = 1024 * 1024


def _utc(timestamp):
    return datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


class LocalTarget:
    name = 'local'

    def __init__(self, config):
        root = config.get('root')
        if not isinstance(root, str) or not root.startswith('/'):
            raise TargetError('invalid_target', 'local target root must be an absolute path')
        self.root = Path(root)
        self.min_free_bytes = int(config.get('min_free_bytes', 0))
        self.verify_upload = bool(config.get('verify_upload', False))

    # -- preconditions -----------------------------------------------------
    def free_bytes(self):
        try:
            stats = os.statvfs(self.root)
        except OSError:
            return 0
        return stats.f_bavail * stats.f_frsize

    def free_inodes(self):
        try:
            stats = os.statvfs(self.root)
        except OSError:
            return 0
        return stats.f_favail

    def preflight(self):
        if not self.root.exists() or not self.root.is_dir() or self.root.is_symlink():
            raise TargetError('target_unwritable', 'backup root is missing or not a directory')
        if not os.access(self.root, os.W_OK | os.X_OK):
            raise TargetError('target_unwritable', 'backup root is not writable')
        # Prove writability without leaving state behind.
        probe = self.root / ('.write-probe-%d' % os.getpid())
        try:
            fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        except OSError as error:
            raise TargetError('target_unwritable', 'backup root is not writable: %s' % error.__class__.__name__) from None
        finally:
            try:
                probe.unlink()
            except FileNotFoundError:
                pass
        if self.free_inodes() <= 16:
            raise TargetError('insufficient_space', 'backup filesystem is out of inodes')

    # -- object operations -------------------------------------------------
    def _path(self, key, *, parent_only=False):
        normalize_key(key)
        path = self.root / key
        if not within(self.root, path if not parent_only else path.parent):
            raise PathTraversal(key)
        if path.is_symlink():
            raise TargetError('invalid_key', 'target object is a symlink')
        return path

    def put(self, local, key, *, sha256):
        source = Path(local)
        if not source.is_file():
            raise TargetError('missing_source', 'artifact source disappeared')
        dest = self._path(key)
        dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        part = dest.with_name(dest.name + '.part')
        try:
            part.unlink()
        except FileNotFoundError:
            pass
        digest = hashlib.sha256()
        try:
            fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as target, source.open('rb') as stream:
                while True:
                    block = stream.read(CHUNK)
                    if not block:
                        break
                    digest.update(block)
                    target.write(block)
                target.flush()
                os.fsync(target.fileno())
            if digest.hexdigest() != sha256:
                raise TargetError('sha256_mismatch', 'artifact changed while writing')
            os.replace(part, dest)
            fsync_directory(dest.parent)
        except BaseException:
            try:
                part.unlink()
            except FileNotFoundError:
                pass
            raise
        if self.verify_upload and self.stat(key) is None:
            raise TargetError('verify_failed', 'uploaded object is not visible')

    def get(self, key, dest, *, sha256=None):
        source = self._path(key)
        if not source.is_file():
            raise TargetError('not_found', 'target object not found')
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        with source.open('rb') as stream, dest.open('wb') as target:
            while True:
                block = stream.read(CHUNK)
                if not block:
                    break
                digest.update(block)
                target.write(block)
            target.flush()
            os.fsync(target.fileno())
        if sha256 is not None and digest.hexdigest() != sha256:
            dest.unlink(missing_ok=True)
            raise TargetError('sha256_mismatch', 'downloaded object hash does not match')

    def stat(self, key):
        path = self._path(key)
        if not path.is_file():
            return None
        info = path.stat()
        return RemoteObject(key, info.st_size, sha256_file(path), _utc(info.st_mtime))

    def list(self, prefix=''):
        if prefix:
            normalize_key(prefix.rstrip('/'))
        base = self.root if not prefix else self.root / prefix
        if not base.exists():
            return
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames.sort()
            for filename in sorted(filenames):
                if filename.endswith('.part'):
                    continue
                path = Path(dirpath) / filename
                key = path.relative_to(self.root).as_posix()
                info = path.stat()
                yield RemoteObject(key, info.st_size, None, _utc(info.st_mtime))

    def delete(self, key):
        path = self._path(key)
        if not path.exists():
            return
        if path.is_dir():
            manifest = path / 'manifest.json'
            # Only a complete run directory may be removed through the target.
            if not manifest.is_file():
                raise TargetError('unsafe_delete', 'refusing to delete a directory without a manifest')
            shutil.rmtree(path)
            return
        path.unlink()

    def delete_run(self, snapshot):
        """Remove one committed run directory; never throws for a missing run."""
        if not snapshot or '/' in snapshot or snapshot in ('.', '..'):
            raise PathTraversal(snapshot)
        run = self.root / 'runs' / snapshot
        if not within(self.root, run) or not run.is_dir():
            return
        if not (run / 'manifest.json').is_file():
            raise TargetError('unsafe_delete', 'run directory has no manifest')
        shutil.rmtree(run)
        fsync_directory(run.parent)
