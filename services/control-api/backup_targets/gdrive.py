"""Google Drive target placeholder (rclone-based in M2)."""
from __future__ import annotations

from .base import TargetNotImplemented


class GdriveTarget:
    name = 'gdrive'

    def __init__(self, config):
        if not config.get('rclone_remote') or not config.get('folder_id'):
            raise TargetNotImplemented('gdrive')
        if not config.get('token_file'):
            raise TargetNotImplemented('gdrive')
        self._unsupported()

    def _unsupported(self):
        raise TargetNotImplemented('gdrive')

    def preflight(self):
        self._unsupported()

    def put(self, local, key, *, sha256):
        self._unsupported()

    def get(self, key, dest, *, sha256=None):
        self._unsupported()

    def list(self, prefix=''):
        self._unsupported()

    def stat(self, key):
        self._unsupported()

    def delete(self, key):
        self._unsupported()
