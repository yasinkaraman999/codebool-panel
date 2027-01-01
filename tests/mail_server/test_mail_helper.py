"""Helper logic: validation, state machine, idempotency, DKIM perms, rollback."""
from __future__ import annotations

import json
import re
import shutil
import stat
import types

import pytest


def test_identifier_validation(helper):
    assert helper.valid_domain('Example.COM.') == 'example.com'
    for bad in ('', 'no-dot', '-bad.com', 'a_b.com', 'x' * 300, 'a..b.com'):
        with pytest.raises(helper.HelperError):
            helper.valid_domain(bad)
    assert helper.valid_local('Ops.Team') == 'ops.team'
    for bad in ('', '..', '-x', 'a/b', 'x' * 70):
        with pytest.raises(helper.HelperError):
            helper.valid_local(bad)
    assert helper.valid_selector('MAIL') == 'mail'
    with pytest.raises(helper.HelperError):
        helper.valid_selector('../x')


def test_sql_literal_escapes_quotes(helper):
    assert helper.sql_lit("o'brien") == "'o''brien'"
    assert "'" not in helper.sql_lit('plain').strip("'")


def test_settings_defaults_and_mode(helper, conf, fake_db):
    st = helper.resolve_settings(conf, fake_db, {'mode': 'dev',
                                                 'hostname': 'mail.example.com'})
    assert st['mode'] == 'dev'
    assert st['bind_address'] == '127.0.0.1'
    assert st['message_size_limit_mb'] == 50
    assert st['mydomain'] == 'example.com'
    with pytest.raises(helper.HelperError):
        helper.resolve_settings(conf, fake_db, {'mode': 'staging',
                                                'hostname': 'mail.example.com'})


def test_settings_from_database_win_over_conf(helper, conf):
    from mail_fixtures import FakeDB  # type: ignore
    db = FakeDB(settings={'mode': 'public', 'bind_address': '0.0.0.0',
                          'hostname': 'mail.example.net', 'message_size_limit_mb': 20,
                          'max_connections': 7, 'relayhost': '', 'relay_port': 587,
                          'relay_tls': False})
    st = helper.resolve_settings(conf, db, {})
    assert st['mode'] == 'public'
    assert st['message_size_limit_mb'] == 20
    assert st['max_connections'] == 7
    assert st['relay_tls'] is False


def test_service_state_individual_and_stack(helper, conf, fake_db, monkeypatch):
    active = {'postfix': False, 'dovecot': False, 'opendkim': False}
    calls = []

    def fake_systemctl(name, action, timeout=60):
        calls.append((name, action))
        if action == 'start':
            active[name] = True
        if action == 'stop':
            active[name] = False
        return 0, ''

    monkeypatch.setattr(helper, 'systemctl', fake_systemctl)
    monkeypatch.setattr(helper, 'systemctl_active', lambda name: active[name])

    out = helper.do_service_state(conf, fake_db, {'service': 'postfix', 'desired': True})
    assert out['results'].keys() == {'postfix'}
    assert active['postfix'] is True
    assert active['dovecot'] is False  # individual toggles stay independent
    assert fake_db.updates[-1]['service'] == 'postfix'

    out = helper.do_service_state(conf, fake_db, {'service': 'stack', 'desired': True})
    assert set(out['results']) == {'postfix', 'dovecot', 'opendkim'}
    assert all(active.values())

    helper.do_service_state(conf, fake_db, {'service': 'dovecot', 'desired': False})
    assert active['dovecot'] is False
    assert active['postfix'] is True
    with pytest.raises(helper.HelperError):
        helper.do_service_state(conf, fake_db, {'service': 'exim', 'desired': True})
    with pytest.raises(helper.HelperError):
        helper.do_service_state(conf, fake_db, {'service': 'postfix', 'desired': 'maybe'})


def test_fingerprint_is_stable_and_content_sensitive(helper, conf, fake_db):
    st = helper.resolve_settings(conf, fake_db, {'mode': 'dev',
                                                 'hostname': 'mail.example.com'})
    first = helper.render_all(conf, fake_db, st, [])
    second = helper.render_all(conf, fake_db, st, [])
    assert helper.config_fingerprint(first) == helper.config_fingerprint(second)
    st['hostname'] = 'mail.example.org'
    changed = helper.render_all(conf, fake_db, st, [])
    assert helper.config_fingerprint(first) != helper.config_fingerprint(changed)


def test_write_tree_idempotent_and_rollback(helper, tmp_path):
    target = tmp_path / 'etc' / 'main.cf'
    target.parent.mkdir()
    target.write_text('original')
    backup = tmp_path / 'backup'
    backup.mkdir()

    files = {str(target): ('new-content\n', 0o644, '')}
    helper.write_tree(files, str(backup))
    assert target.read_text() == 'new-content\n'
    helper.write_tree(files, str(backup))
    assert target.read_text() == 'new-content\n'
    # Simulate a validation failure: restore the newest snapshot.
    snapshots = sorted(backup.iterdir())
    helper.restore(str(snapshots[0]))
    assert target.read_text() == 'original'


def test_dkim_generation_sets_0600(helper, conf, fake_db, monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[0] == 'opendkim-genkey':
            keydir = cmd[cmd.index('-D') + 1]
            selector = cmd[cmd.index('-s') + 1]
            import pathlib
            (pathlib.Path(keydir) / (selector + '.private')).write_text('PRIVATE')
            (pathlib.Path(keydir) / (selector + '.txt')).write_text(
                'mail._domainkey IN TXT ( "v=DKIM1; k=rsa; " "p=ABC123" )\n')
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr(helper, 'run', fake_run)
    out = helper.do_dkim(conf, fake_db, {'domain': 'Example.com'})
    key = f"{conf['dkim_dir']}/example.com/mail.private"
    assert stat.S_IMODE(__import__('os').stat(key).st_mode) == 0o600
    assert out['dns_name'] == 'mail._domainkey.example.com'
    assert out['dns_value'] == 'v=DKIM1; k=rsa; p=ABC123'
    assert out['spf'].startswith('v=spf1')
    assert out['dmarc'].startswith('v=DMARC1')
    assert all('-p' not in cmd for cmd in calls)


def test_password_hash_never_uses_argv(helper, monkeypatch):
    crypt = pytest.importorskip('crypt')
    if not hasattr(crypt, 'METH_SHA256'):
        pytest.skip('crypt module unavailable')
    seen = []

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr(helper, 'run', fake_run)
    value = helper.hash_password('correct-horse-battery')
    assert value.startswith('{SHA512-CRYPT}$6$')
    assert seen == []


def test_mailbox_password_is_not_echoed(helper, conf, fake_db, monkeypatch):
    monkeypatch.setattr(helper, 'ensure_maildir', lambda *a, **k: None)
    monkeypatch.setattr(helper, 'hash_password', lambda pw: '{SHA512-CRYPT}$6$x')
    fake_db.domain_upsert = lambda domain: None
    fake_db.mailbox_upsert = lambda *a, **k: True
    out = helper.do_mailbox(conf, fake_db, {'domain': 'example.com',
                                            'local_part': 'ops',
                                            'password': 'super-secret-value'})
    assert 'super-secret-value' not in json.dumps(out)
    assert '$6$' not in json.dumps(out)


def test_no_secret_in_subprocess_argv():
    from pathlib import Path
    source = (Path(__file__).resolve().parents[2] / 'ops' / 'mail-server'
              / 'cloudpanel-mail-helper').read_text(encoding='utf-8')
    # The helper must not pass a password to any child process.
    for line in source.splitlines():
        if 'subprocess.run(' in line or line.strip().startswith('run(['):
            assert 'password' not in line.lower()
    assert 'doveadm pw -p' not in source
    assert 'openssl passwd' not in source


def test_quota_validation_and_defaults(helper, conf, fake_db, monkeypatch):
    monkeypatch.setattr(helper, 'ensure_maildir', lambda *a, **k: None)
    out = helper.do_mailbox(conf, fake_db, {'domain': 'example.com', 'local_part': 'a',
                                            'password_crypt': '{SHA512-CRYPT}$6$x'})
    assert out['quota_mb'] == 1024
    assert out['stored'] is False  # API owns PostgreSQL
    assert out['email'] == 'a@example.com'
    with pytest.raises(helper.HelperError):
        helper.do_mailbox(conf, fake_db, {'domain': 'example.com', 'local_part': 'a',
                                          'password_crypt': '{SHA512-CRYPT}$6$x',
                                          'quota_mb': -1})


def test_api_payload_contract(helper, conf, fake_db, monkeypatch):
    monkeypatch.setattr(helper, 'ensure_maildir', lambda *a, **k: None)
    out = helper.do_mailbox(conf, fake_db, {
        'domain': 'example.com', 'local_part': 'info',
        'password_crypt': '{SHA512-CRYPT}$6$abcdefgh$' + 'a' * 86,
        'quota_mb': 2048, 'active': True})
    assert out['quota_mb'] == 2048
    assert out['active'] is True
    with pytest.raises(helper.HelperError):
        helper.do_mailbox(conf, fake_db, {'domain': 'example.com', 'local_part': 'info',
                                          'password_crypt': 'plaintext'})


def test_sync_maps_uses_api_inventory(helper, conf, fake_db, monkeypatch):
    seen = {}

    def fake_apply(c, d, payload, domains_override=None, allow_reload=True):
        seen['domains'] = domains_override
        return {'status': 'ok'}

    monkeypatch.setattr(helper, '_apply', fake_apply)
    helper.do_sync(conf, fake_db, {'domains': [
        {'domain': 'A.example', 'active': True, 'dkim_selector': 'mail'},
        {'domain': 'b.example', 'active': False, 'dkim_selector': 'sel'},
    ]})
    assert seen['domains'] == [{'domain': 'a.example', 'selector': 'mail'}]


def test_hosting_settings_table_is_preferred(helper, conf, monkeypatch):
    db = helper.DB(conf)
    monkeypatch.setattr(db, 'table_exists', lambda table: table == 'mail_hosting_settings')
    monkeypatch.setattr(db, 'columns', lambda table: {'hostname', 'message_size_limit_mb'})
    monkeypatch.setattr(db, 'rows', lambda sql: [{'mode': 'public', 'hostname': 'mail.example.com',
                                                  'message_size_limit_mb': 25,
                                                  'relay_tls': 'none'}])
    settings = db.settings()
    assert settings['mode'] == 'public'
    assert settings['relay_tls'] == 'none'


def test_firewall_mode_is_idempotent(helper, conf, monkeypatch):
    calls = []
    rules = {'text': 'Status: active\n25/tcp ALLOW Anywhere\n'}

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[1] == 'status':
            return types.SimpleNamespace(returncode=0, stdout=rules['text'], stderr='')
        if cmd[1] == 'allow':
            rules['text'] += cmd[2] + ' ALLOW Anywhere\n'
        if cmd[1] == 'delete':
            rules['text'] = rules['text'].replace(cmd[3] + ' ALLOW Anywhere\n', '')
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr(helper.shutil, 'which', lambda name: '/usr/sbin/ufw')
    monkeypatch.setattr(helper, 'run', fake_run)
    first = helper.sync_firewall(conf, 'public')
    assert first['changed'] is True
    assert sum(1 for call in calls if call[:2] == ['ufw', 'allow']) == 6  # 25 existed
    assert ['ufw', 'allow', '110/tcp'] in calls and ['ufw', 'allow', '995/tcp'] in calls
    calls.clear()
    assert helper.sync_firewall(conf, 'public')['changed'] is False
    assert calls == [['ufw', 'status']]
    assert helper.sync_firewall(conf, 'dev')['changed'] is True
    assert ['ufw', 'delete', 'allow', '25/tcp'] in calls
    assert helper.sync_firewall(conf, 'dev')['changed'] is False


def test_service_actual_text_column(helper, conf, monkeypatch):
    db = helper.DB(conf)
    calls = []
    monkeypatch.setattr(db, 'table_exists', lambda table: True)
    monkeypatch.setattr(db, 'columns', lambda table: {'service', 'desired', 'actual'})

    def fake_psql(sql, timeout=30):
        calls.append(sql)
        if 'data_type' in sql:
            return 'text'
        return ''

    monkeypatch.setattr(db, '_psql', fake_psql)
    db.service_update('postfix', True, 'active')
    assert "'active'" in calls[-1]
    calls.clear()
    monkeypatch.setattr(db, '_psql', lambda sql, timeout=30: (
        'boolean' if 'data_type' in sql else calls.append(sql) or ''))
    db.service_update('postfix', False, 'inactive')
    assert 'false' in calls[-1]


def test_status_exposes_usage_and_dkim(helper, conf, monkeypatch):
    monkeypatch.setattr(helper, 'systemctl_active', lambda name: name != 'opendkim')
    fake_db = type('StatusDB', (), {
        'service_desired': lambda self: {'postfix': {'desired': True}},
        'service_update': lambda *a, **k: None,
        'mailbox_addresses': lambda self: [{'domain': 'example.com',
                                            'local_part': 'info'}],
        'domains': lambda self: [{'domain': 'example.com', 'selector': 'mail'}],
    })()
    keydir = __import__('pathlib').Path(conf['dkim_dir']) / 'example.com'
    keydir.mkdir(parents=True)
    (keydir / 'mail.txt').write_text('mail._domainkey IN TXT ( "v=DKIM1; k=rsa; " "p=ABC" )')
    out = helper.do_status(conf, fake_db)
    assert out['services']['stack']['actual'] == 'inactive'
    assert out['services']['opendkim']['actual'] == 'inactive'
    assert out['mailboxes']['info@example.com']['used_mb'] >= 0
    assert out['disk']['total_mb'] > 0
    assert out['dkim']['example.com']['public_key'] == 'ABC'


def test_reconcile_reports_drift_without_reload(helper, conf, fake_db, monkeypatch):
    monkeypatch.setattr(helper, 'resolve_settings',
                        lambda c, d, o: {'mode': 'dev', 'hostname': 'mail.example.com',
                                         'mydomain': 'example.com', 'bind_address': '127.0.0.1',
                                         'relayhost': '', 'relay_port': 587, 'relay_tls': True,
                                         'message_size_limit_mb': 10, 'max_connections': 5,
                                         'tls_cert': conf['tls_cert'], 'tls_key': conf['tls_key'],
                                         'db_name': 'cloudpanel_control', 'db_error': None})
    monkeypatch.setattr(helper, 'render_all', lambda *a: {'/tmp/x': ('a', 0o644, '')})
    monkeypatch.setattr(helper, 'do_apply', lambda *a, **k: {'status': 'ok'})
    monkeypatch.setattr(helper, 'systemctl_active', lambda name: True)
    monkeypatch.setattr(helper, 'systemctl', lambda *a, **k: (0, ''))
    out = helper.do_reconcile(conf, fake_db, {})
    assert out['drift'] is True
    assert out['status'] == 'ok'
    assert out['purged_deleted'] == 0


def test_firewall_source_restriction_is_idempotent(helper, conf, monkeypatch):
    calls = []
    source = '10.20.55.0/24'
    rules = {'text': 'Status: active\n25/tcp ALLOW Anywhere\n'}

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[1] == 'status':
            return types.SimpleNamespace(returncode=0, stdout=rules['text'], stderr='')
        if cmd[1] == 'allow' and cmd[2] == 'from':
            port = cmd[7]
            rules['text'] += '%s/tcp ALLOW %s\n' % (port, cmd[3])
        elif cmd[1] == 'allow':
            rules['text'] += cmd[2] + ' ALLOW Anywhere\n'
        elif cmd[1] == 'delete' and cmd[2] == 'from':
            port = cmd[7]
            rules['text'] = rules['text'].replace(
                '%s/tcp ALLOW %s\n' % (port, cmd[3]), '')
        elif cmd[1] == 'delete':
            rules['text'] = rules['text'].replace(
                cmd[3] + ' ALLOW Anywhere\n', '')
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr(helper.shutil, 'which', lambda name: '/usr/sbin/ufw')
    monkeypatch.setattr(helper, 'run', fake_run)
    first = helper.sync_firewall(conf, 'public', source)
    assert first['changed'] is True
    # 25 had a world rule: delete it and add the source rule; the other four
    # ports only get the source rule. No world rule may remain.
    assert ['ufw', 'delete', 'allow', '25/tcp'] in calls
    for port in (25, 143, 993, 587, 465):
        assert ['ufw', 'allow', 'from', source, 'to', 'any', 'port',
                str(port), 'proto', 'tcp'] in calls
    assert 'Anywhere' not in rules['text']
    calls.clear()
    assert helper.sync_firewall(conf, 'public', source)['changed'] is False
    assert calls == [['ufw', 'status']]
    assert helper.sync_firewall(conf, 'dev', source)['changed'] is True
    assert ['ufw', 'delete', 'allow', 'from', source, 'to', 'any',
            'port', '25', 'proto', 'tcp'] in calls
