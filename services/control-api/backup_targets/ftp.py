"""FTP/FTPS target placeholder. Credentials are file paths, never literals."""
from __future__ import annotations

from .base import TargetNotImplemented


class FtpTarget:
    name = 'ftp'

    def __init__(self, config):
        if not config.get('host') or not config.get('path'):
            raise TargetNotImplemented('ftp')
        for key in ('user_file', 'password_file'):
            if not config.get(key):
                raise TargetNotImplemented('ftp')
        self._unsupported()

    def _unsupported(self):
        raise TargetNotImplemented('ftp')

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
