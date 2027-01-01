"""Target protocol, key validation and small shared helpers (stdlib only)."""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Iterable, NamedTuple, Protocol, runtime_checkable

KEY_RE = re.compile(r'\A[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\Z')


class TargetError(Exception):
    """Reviewed target failure with a machine code (never raw backend output)."""

    def __init__(self, code, detail=''):
        super().__init__(code)
        self.code = code
        self.detail = detail


class TargetNotImplemented(TargetError):
    def __init__(self, name):
        super().__init__('not_implemented', '%s target is not implemented in M1' % name)


class PathTraversal(TargetError):
    def __init__(self, key=''):
        super().__init__('invalid_key', 'unsafe target key: %r' % (key,))


class RemoteObject(NamedTuple):
    key: str
    bytes: int
    sha256: str | None
    mtime: str | None


@runtime_checkable
class Target(Protocol):
    name: str

    def preflight(self) -> None:
        ...

    def put(self, local, key: str, *, sha256: str) -> None:
        ...

    def get(self, key: str, dest, *, sha256: str | None = None) -> None:
        ...

    def list(self, prefix: str = '') -> Iterable[RemoteObject]:
        ...

    def stat(self, key: str) -> RemoteObject | None:
        ...

    def delete(self, key: str) -> None:
        ...


def normalize_key(key):
    """Reject absolute keys, traversal, control bytes and empty segments."""
    if not isinstance(key, str) or not key or len(key) > 512:
        raise PathTraversal(key)
    if key.startswith('/') or '\\' in key or '\x00' in key:
        raise PathTraversal(key)
    if any(segment in ('', '.', '..') for segment in key.split('/')):
        raise PathTraversal(key)
    if not KEY_RE.match(key):
        raise PathTraversal(key)
    return key


def sha256_file(path, chunk=1024 * 1024):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        while True:
            block = stream.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def fsync_directory(path):
    fd = os.open(str(path), os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def within(root: Path, candidate: Path) -> bool:
    root = root.resolve()
    try:
        candidate.resolve().relative_to(root)
    except ValueError:
        return False
    return True
