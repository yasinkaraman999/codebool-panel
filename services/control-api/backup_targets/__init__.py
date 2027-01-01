"""Pluggable backup target contract shared by the helper and ops tooling.

Remote backends share the rclone transport: the helper never links a provider
SDK and never sees credentials, only a root-owned rclone.conf path. `s3` (and
the generic `rclone` name) are implemented; `ftp`/`gdrive` stay config-file
stubs until their rclone remotes are enabled by an operator.
"""
from .base import (
    PathTraversal,
    RemoteObject,
    Target,
    TargetError,
    TargetNotImplemented,
    normalize_key,
    sha256_file,
)
from .local import LocalTarget
from .rclone import RcloneTarget, S3Target
from .ftp import FtpTarget
from .gdrive import GdriveTarget

TARGETS = {
    'local': LocalTarget,
    'rclone': RcloneTarget,
    's3': S3Target,
    'ftp': FtpTarget,
    'gdrive': GdriveTarget,
}


def make_target(config):
    """Build a target from the validated `target` object of backup.json."""
    if not isinstance(config, dict):
        raise TargetError('invalid_target', 'target must be an object')
    name = config.get('name')
    if name not in TARGETS:
        raise TargetError('invalid_target', 'unknown backup target: %r' % (name,))
    return TARGETS[name](config)


__all__ = [
    'PathTraversal', 'RemoteObject', 'Target', 'TargetError',
    'TargetNotImplemented', 'normalize_key', 'sha256_file',
    'LocalTarget', 'RcloneTarget', 'S3Target', 'FtpTarget', 'GdriveTarget',
    'TARGETS', 'make_target',
]
