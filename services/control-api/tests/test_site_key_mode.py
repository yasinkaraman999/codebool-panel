"""Site TLS key permissions are enforced at issuance and regeneration."""
import os
import stat
from pathlib import Path

import pytest

import site_helper


def test_issued_key_is_hardened_to_0600(tmp_path, monkeypatch):
    monkeypatch.setattr(site_helper, 'SSL_DIRECTORY', tmp_path)
    key = tmp_path / 'app.test.key'
    key.write_text('private-pem')
    os.chmod(key, 0o644)
    site_helper.harden_site_key('app.test')
    assert stat.S_IMODE(key.stat().st_mode) == 0o600


def test_hardening_preserves_missing_resumed_key(tmp_path, monkeypatch):
    monkeypatch.setattr(site_helper, 'SSL_DIRECTORY', tmp_path)
    assert site_helper.harden_site_key('new.test') == tmp_path / 'new.test.key'


def test_hardening_rejects_symlink_and_unsafe_domain(tmp_path, monkeypatch):
    monkeypatch.setattr(site_helper, 'SSL_DIRECTORY', tmp_path)
    target = tmp_path / 'elsewhere.key'
    target.write_text('x')
    os.symlink(target, tmp_path / 'app.test.key')
    with pytest.raises(RuntimeError):
        site_helper.harden_site_key('app.test')
    with pytest.raises(RuntimeError):
        site_helper.harden_site_key('../etc/passwd')
