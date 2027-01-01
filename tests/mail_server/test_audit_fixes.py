"""Regression tests for the mail audit defects (relay, AUTH, purge, toggles)."""
from __future__ import annotations

import os
import stat
import types
from pathlib import Path

import pytest


def render(helper, conf, db, overrides, domains=None):
    st = helper.resolve_settings(conf, db, overrides)
    return st, helper.render_all(conf, db, st, domains or [])


def _certs(tmp_path):
    cert = tmp_path / 'cert.pem'
    key = tmp_path / 'key.pem'
    cert.write_text('cert')
    key.write_text('key')
    return str(cert), str(key)


def test_no_open_relay_in_rendered_config(helper, conf, fake_db, tmp_path):
    cert, key = _certs(tmp_path)
    for mode, bind in (('dev', '127.0.0.1'), ('public', '0.0.0.0')):
        _, files = render(helper, conf, fake_db, {
            'mode': mode, 'hostname': 'mail.example.com', 'bind_address': bind,
            'tls_cert': cert, 'tls_key': key})
        main = files['/etc/postfix/main.cf'][0]
        master = files['/etc/postfix/master.cf'][0]
        assert 'mynetworks = 127.0.0.1/32 [::1]/128' in main
        assert '127.0.0.0/8' not in main
        assert 'permit_mynetworks' not in main
        assert 'reject_unauth_destination' in main
        assert 'smtpd_tls_auth_only = yes' in main
        # Port 25 must never offer SASL/AUTH; 587 requires STARTTLS first.
        smtp_line = next(line for line in master.splitlines()
                         if 'syslog_name=postfix/smtp' in line)
        assert 'smtpd_sasl_auth_enable=no' in smtp_line
        assert 'smtpd_sasl_auth_enable=no' in master
        assert 'smtpd_tls_security_level=encrypt' in master
        assert 'smtpd_tls_auth_only=yes' in master


def test_public_mode_has_no_smtps_auth_before_tls(helper, conf, fake_db, tmp_path):
    cert, key = _certs(tmp_path)
    _, files = render(helper, conf, fake_db, {
        'mode': 'public', 'hostname': 'mail.example.com', 'bind_address': '0.0.0.0',
        'tls_cert': cert, 'tls_key': key})
    master = files['/etc/postfix/master.cf'][0]
    smtps = [line for line in master.splitlines() if line.startswith('smtps')]
    assert smtps and 'smtpd_tls_wrappermode=yes' in smtps[0]


def test_zero_and_empty_settings_are_rejected(helper, conf, fake_db):
    for key in ('message_size_limit_mb', 'max_connections', 'relay_port'):
        with pytest.raises(helper.HelperError):
            helper.resolve_settings(conf, fake_db, {
                'mode': 'dev', 'hostname': 'mail.example.com', key: 0})
    with pytest.raises(helper.HelperError):
        helper.resolve_settings(conf, fake_db, {
            'mode': 'dev', 'hostname': 'mail.example.com', 'bind_address': ''})
    with pytest.raises(helper.HelperError):
        helper.resolve_settings(conf, fake_db, {
            'mode': 'dev', 'hostname': '', 'bind_address': '127.0.0.1'})


def test_stack_failure_rolls_back_started_services(helper, conf, fake_db, monkeypatch):
    active = {'postfix': False, 'dovecot': False, 'opendkim': False}

    def fake_systemctl(name, action, timeout=60):
        if action == 'start' and name == 'opendkim':
            return 1, 'boom'
        if action == 'start':
            active[name] = True
        if action == 'stop':
            active[name] = False
        return 0, ''

    monkeypatch.setattr(helper, 'systemctl', fake_systemctl)
    monkeypatch.setattr(helper, 'systemctl_active', lambda name: active[name])
    out = helper.do_service_state(conf, fake_db, {'service': 'stack', 'desired': True})
    assert out['status'] == 'degraded'
    assert active == {'postfix': False, 'dovecot': False, 'opendkim': False}
    for name in ('postfix', 'dovecot', 'opendkim', 'stack'):
        row = fake_db.desired[name]
        assert row['desired'] is False
        assert row['actual'] in ('inactive', 'failed')
    assert any('opendkim' in (u['error'] or '') for u in fake_db.updates)


def test_domain_delete_purges_dkim_without_purge_flag(helper, conf, fake_db, monkeypatch, tmp_path):
    domain = 'gone.example'
    keydir = Path(conf['dkim_dir']) / domain
    keydir.mkdir(parents=True)
    (keydir / 'mail.private').write_text('PRIVATE')
    seen = {}

    def fake_apply(c, d, payload, domains_override=None, allow_reload=True):
        seen['domains'] = domains_override
        return {'status': 'ok'}

    monkeypatch.setattr(helper, '_apply', fake_apply)
    out = helper.do_domain_delete(conf, fake_db, {'domain': domain})
    assert out['purged'] is True
    assert not keydir.exists()
    assert seen['domains'] == []


def test_vmail_root_is_0700(helper, conf, fake_db):
    helper.ensure_maildir(conf, 'example.com', 'ops')
    mode = stat.S_IMODE(os.stat(conf['vmail_home']).st_mode)
    assert mode == 0o700
    home = Path(conf['vmail_home']) / 'example.com' / 'ops'
    assert stat.S_IMODE(os.stat(home).st_mode) == 0o700


def test_dkim_minimum_key_bits_is_2048(helper, conf, fake_db, tmp_path):
    cert, key = _certs(tmp_path)
    _, files = render(helper, conf, fake_db, {
        'mode': 'dev', 'hostname': 'mail.example.com',
        'tls_cert': cert, 'tls_key': key})
    assert 'MinimumKeyBits          2048' in files['/etc/opendkim.conf'][0]


def test_tls_defaults_live_under_etc_ssl_mail(helper):
    assert helper.DEFAULTS['tls_cert'] == '/etc/ssl/mail/fullchain.pem'
    assert helper.DEFAULTS['tls_key'] == '/etc/ssl/mail/privkey.pem'
