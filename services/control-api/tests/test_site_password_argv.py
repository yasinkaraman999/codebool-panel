"""No site password may travel on clpctl argv (journald leak).

`clpctl site:add:*` only accepts `--siteUserPassword=` on argv: there is no
stdin, `--password-stdin` or `--password-file` option. The helper therefore
generates no site password at all; the account is created with a fixed,
non-secret placeholder and immediately locked (`passwd -l`) with a nologin
shell, so SSH keys are the only access path.
"""
import json

import pytest

import site_helper

SITE_ID = '11111111-1111-4111-8111-111111111111'
SITE = {'id': SITE_ID, 'domain': 'app.test', 'kind': 'php', 'profile': 'micro',
        'owner_id': '22222222-2222-4222-8222-222222222222'}


def provision_calls(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(site_helper, 'manifest', lambda identifier: dict(SITE))
    monkeypatch.setattr(site_helper, 'BASE', tmp_path / 'sites')
    monkeypatch.setattr(site_helper, 'JOURNALS', tmp_path / 'journals')
    monkeypatch.setattr(site_helper, 'trusted', lambda path: None)
    monkeypatch.setattr(site_helper, 'preflight', lambda *a: None)
    monkeypatch.setattr(site_helper, 'harden_site_key', lambda *a: None)
    monkeypatch.setattr(site_helper, 'verify_site', lambda *a: None)
    monkeypatch.setattr(site_helper, 'ensure_site_ownership', lambda *a: None)
    monkeypatch.setattr(site_helper, 'waf_gate', lambda *a: None)
    monkeypatch.setattr(site_helper, 'verify_health', lambda *a: None)
    for name in ('starter_php', 'php_runtime'):
        monkeypatch.setattr(site_helper, name, lambda *a, **k: None)
    monkeypatch.setattr(site_helper, 'command',
                        lambda args, timeout=150: calls.append(list(args)) or '')
    return calls


def test_clpctl_argv_contains_no_generated_password(tmp_path, monkeypatch):
    token_calls = []
    real_token = site_helper.secrets.token_hex

    def spy(size=8):
        token_calls.append(size)
        return real_token(size)

    monkeypatch.setattr(site_helper.secrets, 'token_hex', spy)
    calls = provision_calls(tmp_path, monkeypatch)
    result = site_helper.provision(SITE_ID)
    assert result['status'] == 'ready'
    clpctl = next(call for call in calls if call[0] == '/usr/bin/clpctl')
    password_args = [arg for arg in clpctl if arg.startswith('--siteUserPassword=')]
    assert password_args == ['--siteUserPassword=' + site_helper.LOCKED_SITE_PASSWORD]
    assert site_helper.LOCKED_SITE_PASSWORD == 'cloudpanel-locked-account'
    # A generated site secret (32 random bytes / 64 hex chars) is never made.
    assert 32 not in token_calls
    for arg in clpctl:
        value = arg.split('=', 1)[1] if '=' in arg else arg
        assert not (len(value) == 64 and all(c in '0123456789abcdef' for c in value))
    # The account is invalidated in the same provisioning run.
    user = 'ks' + SITE_ID.replace('-', '')[:18]
    assert ['/usr/bin/passwd', '-l', user] in calls
    assert ['/usr/sbin/usermod', '-s', '/usr/sbin/nologin', user] in calls
    journal = json.loads((tmp_path / 'journals' / (SITE_ID + '.json')).read_text())
    assert journal['stage'] == 'ready'


def test_failed_provision_still_locks_the_account(tmp_path, monkeypatch):
    """A mid-provision failure must not leave an interactive site account."""
    calls = provision_calls(tmp_path, monkeypatch)

    def boom(*args, **kwargs):
        raise RuntimeError('provision interrupted after the CLI created the user')

    monkeypatch.setattr(site_helper, 'verify_site', boom)
    with pytest.raises(RuntimeError):
        site_helper.provision(SITE_ID)

    user = 'ks' + SITE_ID.replace('-', '')[:18]
    assert ['/usr/bin/passwd', '-l', user] in calls
    assert ['/usr/sbin/usermod', '-s', '/usr/sbin/nologin', user] in calls
    # The journal never claims the site is ready.
    journal = json.loads((tmp_path / 'journals' / (SITE_ID + '.json')).read_text())
    assert journal['stage'] == 'created'
