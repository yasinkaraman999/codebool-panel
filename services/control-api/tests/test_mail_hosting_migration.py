"""Migration 018: mail hosting tables, seeds, checks, cascade and re-apply."""
from pathlib import Path

import pytest
from psycopg.errors import CheckViolation, ForeignKeyViolation, UniqueViolation

from database import connect

MIGRATION = (Path(__file__).resolve().parents[1] / 'migrations'
             / '018_mail_hosting.sql')

HASH = '{SHA512-CRYPT}$6$' + 'a' * 16 + '$' + 'b' * 86


def domain_id(db, domain='mail.example.test', site_id=None, selector='mail'):
    return db.execute(
        'INSERT INTO mail_domains(site_id,domain,dkim_selector) VALUES(%s,%s,%s)'
        ' RETURNING id', (site_id, domain, selector)).fetchone()['id']


def test_mail_hosting_tables_and_version(pg_dsn):
    with connect(pg_dsn) as db:
        tables = {row['table_name'] for row in db.execute(
            'SELECT table_name FROM information_schema.tables'
            ' WHERE table_schema=current_schema()')}
        assert {'mail_domains', 'mailboxes', 'mail_aliases',
                'mail_hosting_settings', 'mail_service_state'} <= tables
        assert db.execute(
            'SELECT version FROM schema_migrations WHERE version=18').fetchone()


def test_outbound_mailer_tables_are_not_redefined(pg_dsn):
    with connect(pg_dsn) as db:
        columns = {row['column_name'] for row in db.execute(
            "SELECT column_name FROM information_schema.columns"
            " WHERE table_schema=current_schema() AND table_name='mail_settings'")}
        assert {'host', 'port', 'username', 'from_addr', 'enabled'} <= columns
        assert 'bind_address' not in columns
        assert db.execute(
            "SELECT to_regclass('mail_hosting_settings') AS t").fetchone()['t']


def test_mail_hosting_indexes(pg_dsn):
    with connect(pg_dsn) as db:
        indexes = {row['indexname'] for row in db.execute(
            'SELECT indexname FROM pg_indexes WHERE schemaname=current_schema()')}
        assert {'mail_domains_site', 'mail_domains_active', 'mailboxes_domain',
                'mail_aliases_domain', 'mail_events_domain'} <= indexes


def test_settings_seed_is_dev_loopback_relay(pg_dsn):
    with connect(pg_dsn) as db:
        row = db.execute('SELECT * FROM mail_hosting_settings WHERE id').fetchone()
        assert (row['mode'], row['bind_address'], row['relayhost'],
                row['relay_port'], row['relay_tls']) == (
                    'dev', '127.0.0.1', 'mail.acmehost.example', 587, 'starttls')
        assert row['message_size_limit_mb'] == 25
        assert db.execute('SELECT count(*) AS n FROM mail_hosting_settings'
                          ).fetchone()['n'] == 1


def test_four_service_rows_are_seeded_disabled(pg_dsn):
    with connect(pg_dsn) as db:
        rows = db.execute(
            'SELECT service,desired,actual FROM mail_service_state'
            ' ORDER BY service').fetchall()
        assert [(row['service'], row['desired'], row['actual']) for row in rows] == [
            ('dovecot', False, 'unknown'), ('opendkim', False, 'unknown'),
            ('postfix', False, 'unknown'), ('stack', False, 'unknown')]


def test_quota_range_checks(pg_dsn):
    with connect(pg_dsn) as db:
        did = domain_id(db)
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mailboxes(domain_id,local_part,password_crypt,'
                       'quota_mb) VALUES(%s,%s,%s,%s)', (did, 'info', HASH, 102401))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mailboxes(domain_id,local_part,password_crypt,'
                       'quota_mb) VALUES(%s,%s,%s,%s)', (did, 'info', HASH, -1))


def test_local_part_regex_and_lowercase(pg_dsn):
    with connect(pg_dsn) as db:
        did = domain_id(db, 'regex.example.test')
        db.execute('INSERT INTO mailboxes(domain_id,local_part,password_crypt)'
                   " VALUES(%s,'valid.name',%s)", (did, HASH))
    for local in ('Bad', '.lead', 'trail.', 'sp ace', 'a' * 65):
        with pytest.raises(CheckViolation):
            with connect(pg_dsn) as db:
                db.execute('INSERT INTO mailboxes(domain_id,local_part,password_crypt)'
                           ' VALUES(%s,%s,%s)', (did, local, HASH))


def test_password_column_rejects_plaintext_and_unknown_scheme(pg_dsn):
    with connect(pg_dsn) as db:
        did = domain_id(db, 'hash.example.test')
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mailboxes(domain_id,local_part,password_crypt)'
                       " VALUES(%s,'plain','hunter2')", (did,))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mailboxes(domain_id,local_part,password_crypt)'
                       " VALUES(%s,'md5','{CRYPT}$1$abc$def')", (did,))


def test_domain_regex_and_lowercase(pg_dsn):
    for value in ('UPPER.example.test', 'no space.test', '-lead.test'):
        with pytest.raises(CheckViolation):
            with connect(pg_dsn) as db:
                db.execute('INSERT INTO mail_domains(domain) VALUES(%s)', (value,))


def test_domain_unique_and_mailbox_unique(pg_dsn):
    with connect(pg_dsn) as db:
        did = domain_id(db, 'dup.example.test')
        db.execute('INSERT INTO mailboxes(domain_id,local_part,password_crypt)'
                   " VALUES(%s,'info',%s)", (did, HASH))
    with pytest.raises(UniqueViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mail_domains(domain)'
                       " VALUES('dup.example.test')")
    with pytest.raises(UniqueViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mailboxes(domain_id,local_part,password_crypt)'
                       " VALUES(%s,'info',%s)", (did, HASH))


def test_alias_destination_and_duplicate(pg_dsn):
    with connect(pg_dsn) as db:
        did = domain_id(db, 'alias.example.test')
        db.execute('INSERT INTO mail_aliases(domain_id,source_local,destination)'
                   " VALUES(%s,'sales','info@example.test')", (did,))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mail_aliases(domain_id,source_local,destination)'
                       " VALUES(%s,'bad','not-an-address')", (did,))
    with pytest.raises(UniqueViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mail_aliases(domain_id,source_local,destination)'
                       " VALUES(%s,'sales','info@example.test')", (did,))


def test_domain_delete_cascades_mailboxes_and_aliases(pg_dsn):
    with connect(pg_dsn) as db:
        did = domain_id(db, 'cascade.example.test')
        db.execute('INSERT INTO mailboxes(domain_id,local_part,password_crypt)'
                   " VALUES(%s,'one',%s)", (did, HASH))
        db.execute('INSERT INTO mail_aliases(domain_id,source_local,destination)'
                   " VALUES(%s,'two','one@example.test')", (did,))
        db.execute('DELETE FROM mail_domains WHERE id=%s', (did,))
        assert db.execute('SELECT count(*) AS n FROM mailboxes').fetchone()['n'] == 0
        assert db.execute('SELECT count(*) AS n FROM mail_aliases').fetchone()['n'] == 0


def test_domain_site_foreign_key(pg_dsn):
    with pytest.raises(ForeignKeyViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mail_domains(site_id,domain)'
                       " VALUES('missing-site','fk.example.test')")


def test_service_enum_check(pg_dsn):
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO mail_service_state(service) VALUES('nginx')")
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("UPDATE mail_service_state SET actual='running'"
                       " WHERE service='stack'")


def test_settings_mode_and_bind_checks(pg_dsn):
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("UPDATE mail_hosting_settings SET mode='prod'")
    with connect(pg_dsn) as db:
        db.execute("UPDATE mail_hosting_settings SET mode='public',"
                   " bind_address='0.0.0.0'")


def test_mail_events_accept_hosting_events_and_links(pg_dsn):
    with connect(pg_dsn) as db:
        did = domain_id(db, 'audit.example.test')
        db.execute("INSERT INTO mail_events(event,domain_id,detail)"
                   " VALUES('domain-create',%s,'{\"domain\":\"audit.example.test\"}'::jsonb)",
                   (did,))
        assert db.execute("SELECT count(*) AS n FROM mail_events"
                          " WHERE event='domain-create'").fetchone()['n'] == 1
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO mail_events(event) VALUES('unknown-hosting')")


def test_second_apply_fails_on_the_version_insert(pg_dsn):
    with connect(pg_dsn) as db:
        db.execute('DROP TABLE mail_aliases, mailboxes, mail_hosting_settings,'
                   ' mail_service_state, mail_domains CASCADE')
    with pytest.raises(UniqueViolation):
        with connect(pg_dsn) as db:
            db.execute(MIGRATION.read_text())


def test_migration_is_repeatable_before_the_version_row(pg_dsn):
    # The hosting settings/service seeds use ON CONFLICT and the shared event
    # constraint is recreated, so re-running the body cannot duplicate seeds.
    body = MIGRATION.read_text().replace(
        'INSERT INTO schema_migrations(version) VALUES(18);', '')
    with connect(pg_dsn) as db:
        db.execute('DROP TABLE mail_aliases, mailboxes, mail_hosting_settings,'
                   ' mail_service_state, mail_domains CASCADE')
        db.execute(body)
        assert db.execute('SELECT count(*) AS n FROM mail_hosting_settings'
                          ).fetchone()['n'] == 1
        assert db.execute('SELECT count(*) AS n FROM mail_service_state'
                          ).fetchone()['n'] == 4
