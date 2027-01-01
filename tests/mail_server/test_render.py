"""Config rendering: dev/public modes, SQL maps, quota and DKIM tables."""
from __future__ import annotations

from pathlib import Path

import pytest


def render(helper, conf, db, overrides, domains=None):
    st = helper.resolve_settings(conf, db, overrides)
    return st, helper.render_all(conf, db, st, domains or [])


def test_dev_mode_is_loopback_only(helper, conf, fake_db, tmp_path):
    cert = tmp_path / 'cert.pem'
    key = tmp_path / 'key.pem'
    cert.write_text('cert')
    key.write_text('key')
    st, files = render(helper, conf, fake_db, {
        'mode': 'dev', 'hostname': 'mail.example.com',
        'bind_address': '0.0.0.0',  # ignored in dev
        'relayhost': 'mail.acmehost.example', 'relay_port': 587,
        'tls_cert': str(cert), 'tls_key': str(key),
    })
    assert st['bind_address'] == '127.0.0.1'
    main = files['/etc/postfix/main.cf'][0]
    master = files['/etc/postfix/master.cf'][0]
    assert 'inet_interfaces = loopback-only' in main
    assert 'relayhost = [mail.acmehost.example]:587' in main
    assert 'smtp_tls_security_level = encrypt' in main
    assert '127.0.0.1:smtp inet' in master
    assert '127.0.0.1:submission inet' in master
    assert 'smtps     inet' not in master
    assert 'smtpd_milters = inet:127.0.0.1:12301' in main
    assert 'ssl = yes' in files['/etc/dovecot/dovecot.conf'][0]
    assert 'port = 993' in files['/etc/dovecot/dovecot.conf'][0]


def test_public_mode_listeners_and_tls(helper, conf, fake_db, tmp_path):
    cert = tmp_path / 'cert.pem'
    key = tmp_path / 'key.pem'
    cert.write_text('cert')
    key.write_text('key')
    st, files = render(helper, conf, fake_db, {
        'mode': 'public', 'hostname': 'mail.example.com',
        'bind_address': '0.0.0.0', 'relayhost': '',
        'tls_cert': str(cert), 'tls_key': str(key),
    })
    main = files['/etc/postfix/main.cf'][0]
    master = files['/etc/postfix/master.cf'][0]
    dovecot = files['/etc/dovecot/dovecot.conf'][0]
    assert 'inet_interfaces = all' in main
    assert 'smtpd_milters = inet:127.0.0.1:12301' in main
    assert '\nsmtp      inet' in master
    assert 'submission inet' in master
    assert 'smtps     inet' in master
    assert 'smtpd_tls_wrappermode=yes' in master
    assert 'listen = *' in dovecot
    assert 'port = 993' in dovecot
    assert 'ssl = yes' in dovecot
    assert 'disable_plaintext_auth = yes' in dovecot


def test_public_requires_tls_material(helper, conf, fake_db, tmp_path):
    # Never inherit the host's real /etc/ssl/mail material: this asserts the
    # validation path, not the presence of a certificate on the test machine.
    conf.update({'tls_cert': str(tmp_path / 'missing-cert.pem'),
                 'tls_key': str(tmp_path / 'missing-key.pem')})
    with pytest.raises(helper.HelperError):
        render(helper, conf, fake_db, {'mode': 'public', 'hostname': 'mail.example.com',
                                       'bind_address': '0.0.0.0'})


def test_public_rejects_loopback_bind(helper, conf, fake_db, tmp_path):
    with pytest.raises(helper.HelperError):
        render(helper, conf, fake_db, {
            'mode': 'public', 'hostname': 'mail.example.com',
            'bind_address': '127.0.0.1',
        })


def test_sql_map_queries_and_quota(helper, conf, fake_db):
    _, files = render(helper, conf, fake_db, {'mode': 'dev', 'hostname': 'mail.example.com'})
    sql = files['/etc/dovecot/dovecot-sql.conf.ext'][0]
    assert 'driver = pgsql' in sql
    assert 'user=cloudpanel-mail' in sql
    assert "m.local_part = '%n'" in sql
    assert "m.domain = '%d'" in sql
    assert "m.active" in sql
    assert "'*:storage=' || m.quota_mb || 'M'" in sql
    assert 'quota_rule' in sql
    mb = files['/etc/postfix/pgsql-virtual-mailbox-maps.cf'][0]
    assert "m.local_part || '@' || m.domain = '%s'" in mb
    dom = files['/etc/postfix/pgsql-virtual-mailbox-domains.cf'][0]
    assert "domain = '%s'" in dom


def test_domain_id_schema_is_supported(helper, conf):
    from mail_fixtures import FakeDB  # type: ignore
    db = FakeDB(tables=('mail_domains', 'mailboxes'),
                columns={'mail_domains': {'id', 'domain', 'active'},
                         'mailboxes': {'local_part', 'domain_id', 'password_hash',
                                       'quota_mb', 'active'}})
    _, files = render(helper, conf, db, {'mode': 'dev', 'hostname': 'mail.example.com'})
    sql = files['/etc/dovecot/dovecot-sql.conf.ext'][0]
    assert 'JOIN mail_domains d ON d.id = m.domain_id' in sql
    assert "d.domain = '%d'" in sql


def test_migration_018_schema(helper, conf):
    from mail_fixtures import FakeDB  # type: ignore
    db = FakeDB(
        tables=('mail_hosting_settings', 'mail_domains', 'mailboxes', 'mail_aliases'),
        columns={'mail_domains': {'id', 'domain', 'active', 'dkim_selector'},
                 'mailboxes': {'domain_id', 'local_part', 'password_crypt',
                               'quota_mb', 'active'},
                 'mail_aliases': {'domain_id', 'source_local', 'destination', 'active'}},
        settings={'mode': 'dev', 'bind_address': '127.0.0.1',
                  'relayhost': 'mail.acmehost.example', 'relay_port': 587,
                  'relay_tls': 'ssl', 'hostname': 'mail.example.com',
                  'message_size_limit_mb': 25, 'max_connections': 50})
    st, files = render(helper, conf, db, {})
    assert st['relay_tls'] is True
    assert st['relay_wrap'] == 'yes'
    main = files['/etc/postfix/main.cf'][0]
    assert 'smtp_tls_wrappermode = yes' in main
    sql = files['/etc/dovecot/dovecot-sql.conf.ext'][0]
    assert 'm.password_crypt AS password' in sql
    assert 'JOIN mail_domains d ON d.id = m.domain_id' in sql
    aliases = files['/etc/postfix/pgsql-virtual-alias-maps.cf'][0]
    assert "a.source_local || '@' || d.domain" in aliases
    mb = files['/etc/postfix/pgsql-virtual-mailbox-maps.cf'][0]
    assert 'JOIN mail_domains d ON d.id = m.domain_id' in mb


def test_missing_tables_fall_back_to_no_rows(helper, conf):
    from mail_fixtures import FakeDB  # type: ignore
    db = FakeDB(tables=())
    _, files = render(helper, conf, db, {'mode': 'dev', 'hostname': 'mail.example.com'})
    assert 'SELECT 1 WHERE false' in files['/etc/postfix/pgsql-virtual-mailbox-domains.cf'][0]
    assert 'SELECT NULL WHERE false' in files['/etc/dovecot/dovecot-sql.conf.ext'][0]


def test_dkim_tables_and_key_paths(helper, conf, fake_db, tmp_path):
    domains = [{'domain': 'example.com', 'selector': 'mail'},
               {'domain': 'example.org', 'selector': 'sel1'}]
    cert = tmp_path / 'cert.pem'
    key = tmp_path / 'key.pem'
    cert.write_text('cert')
    key.write_text('key')
    _, files = render(helper, conf, fake_db, {'mode': 'public',
                                              'hostname': 'mail.example.com',
                                              'bind_address': '0.0.0.0',
                                              'tls_cert': str(cert),
                                              'tls_key': str(key)},
                      domains)
    signing = files['/etc/opendkim/SigningTable'][0]
    keys = files['/etc/opendkim/KeyTable'][0]
    assert '*@example.com mail._domainkey.example.com' in signing
    assert 'example.com:mail:%s/example.com/mail.private' % conf['dkim_dir'] in keys
    assert 'example.org:sel1:' in keys


def test_render_is_deterministic_for_reconcile(helper, conf, fake_db):
    st = helper.resolve_settings(conf, fake_db, {'mode': 'dev',
                                                 'hostname': 'mail.example.com'})
    first = helper.render_all(conf, fake_db, st, [])
    second = helper.render_all(conf, fake_db, st, [])
    assert helper.config_fingerprint(first) == helper.config_fingerprint(second)
    assert 'GENERATED_AT' not in first['/etc/postfix/main.cf'][0]


def test_every_rendered_file_has_a_mode(helper, conf, fake_db):
    # The rspamd learn pipe programs are executed as vmail by dovecot, so they
    # are the only rendered files allowed to be executable (0o755 root:root).
    executable_pipes = ('rspamd-learn-spam.sh', 'rspamd-learn-ham.sh')
    _, files = render(helper, conf, fake_db, {'mode': 'dev', 'hostname': 'mail.example.com'})
    for path, (content, mode, owner) in files.items():
        assert Path(path).is_absolute()
        if mode == 0o755:
            assert Path(path).name in executable_pipes, path
            assert owner == 'root:root', path
        else:
            assert mode in (0o600, 0o640, 0o644), path
        assert '{{' not in content
        assert owner
    # When the learn sieve is rendered the pipe programs are present and 755.
    for name in executable_pipes:
        matches = [p for p in files if Path(p).name == name]
        if matches:
            assert files[matches[0]][1] == 0o755, matches[0]


def test_unknown_template_token_is_fatal(helper):
    from mail_fixtures import TEMPLATES  # type: ignore
    text = (TEMPLATES / 'main.cf').read_text()
    with pytest.raises(helper.HelperError):
        helper.tokens(text, {})
