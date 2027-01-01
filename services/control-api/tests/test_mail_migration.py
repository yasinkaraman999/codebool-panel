"""Migration 017: singleton settings, queue constraints, audit and secrecy."""
from pathlib import Path

import pytest
from psycopg.errors import CheckViolation, ForeignKeyViolation, UniqueViolation

from database import connect

MIGRATION = Path(__file__).resolve().parents[1] / 'migrations' / '017_mail.sql'


def insert(dsn, subject='Konu', to='a@example.test', key=None):
    with connect(dsn) as db:
        return db.execute(
            'INSERT INTO mail_outbox("to",subject,body_text,idempotency_key)'
            ' VALUES(%s,%s,%s,%s) RETURNING id',
            (to, subject, 'gövde', key or 'key-' + subject)).fetchone()['id']


def test_migration_seventeen_is_recorded(pg_dsn):
    with connect(pg_dsn) as db:
        assert db.execute('SELECT version FROM schema_migrations WHERE version=17').fetchone()
        names = {row['t'] for row in db.execute(
            "SELECT to_regclass('mail_settings') AS t UNION ALL"
            " SELECT to_regclass('mail_outbox') UNION ALL"
            " SELECT to_regclass('mail_events') UNION ALL"
            " SELECT to_regclass('mail_suppression') UNION ALL"
            " SELECT to_regclass('mail_preferences')")}
        assert names == {'mail_settings', 'mail_outbox', 'mail_events',
                         'mail_suppression', 'mail_preferences'}


def test_settings_are_a_singleton_with_safe_defaults(pg_dsn):
    with connect(pg_dsn) as db:
        row = db.execute('SELECT * FROM mail_settings').fetchone()
        assert row['mode'] == 'starttls' and row['port'] == 587
        assert row['enabled'] is False and row['tls_verify'] is True
        assert 'password' not in {key.lower() for key in row}
        assert db.execute('SELECT count(*) AS n FROM mail_settings').fetchone()['n'] == 1


def test_second_settings_row_is_rejected(pg_dsn):
    with pytest.raises(UniqueViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mail_settings(id) VALUES(true)')


def test_no_secret_material_constraint(pg_dsn):
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("UPDATE mail_settings SET username='password=hunter2' WHERE id")
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("UPDATE mail_settings SET from_name='BEGIN RSA PRIVATE KEY' WHERE id")


def test_outbox_status_subject_and_recipient_checks(pg_dsn):
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mail_outbox("to",subject,body_text,idempotency_key)'
                       " VALUES('a@example.test','x',%s,'bad-status')", ('b',))
            db.execute("UPDATE mail_outbox SET status='queued' WHERE idempotency_key='bad-status'")
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mail_outbox("to",subject,body_text,idempotency_key)'
                       " VALUES('a@example.test',%s,'b','bad-subject')", ('a\r\nBcc: x@y.z',))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute('INSERT INTO mail_outbox("to",subject,body_text,idempotency_key)'
                       " VALUES('a@example.test\r\nBcc: x','x','b','bad-to')")


def test_sent_status_requires_sent_at(pg_dsn):
    item = insert(pg_dsn, subject='sent-check', key='sent-check')
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("UPDATE mail_outbox SET status='sent' WHERE id=%s", (item,))


def test_idempotency_key_is_unique_and_indexed(pg_dsn):
    insert(pg_dsn, subject='once', key='same-key')
    with pytest.raises(UniqueViolation):
        insert(pg_dsn, subject='twice', key='same-key')
    with connect(pg_dsn) as db:
        indexes = {row['indexname'] for row in db.execute(
            'SELECT indexname FROM pg_indexes WHERE schemaname=current_schema()')}
        assert {'mail_outbox_idempotency', 'mail_outbox_due',
                'mail_outbox_status_created', 'mail_events_sent'} <= indexes


def test_events_cascade_with_outbox_rows(pg_dsn):
    item = insert(pg_dsn, subject='cascade', key='cascade')
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO mail_events(outbox_id,event) VALUES(%s,'enqueued')", (item,))
    with connect(pg_dsn) as db:
        db.execute('DELETE FROM mail_outbox WHERE id=%s', (item,))
        assert db.execute('SELECT count(*) AS n FROM mail_events WHERE outbox_id=%s',
                          (item,)).fetchone()['n'] == 0


def test_event_type_and_foreign_key_are_enforced(pg_dsn):
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO mail_events(event) VALUES('exploded')")
    with pytest.raises(ForeignKeyViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO mail_events(outbox_id,event)"
                       " VALUES('00000000-0000-0000-0000-000000000000','sent')")


def test_suppression_requires_lowercase_email(pg_dsn):
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO mail_suppression(email,reason) VALUES('bad@example.test','bounce')")
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO mail_suppression(email) VALUES('Bad@Example.test')")


def test_preferences_singleton_and_defaults(pg_dsn):
    with connect(pg_dsn) as db:
        row = db.execute('SELECT * FROM mail_preferences').fetchone()
        assert all(row[key] for key in ('critical', 'warning_digest', 'backup', 'waf'))
        assert row['digest_interval_minutes'] == 60


def test_second_apply_fails_on_the_version_insert(pg_dsn):
    with connect(pg_dsn) as db:
        db.execute('DROP TABLE mail_events, mail_outbox, mail_suppression,'
                   ' mail_preferences, mail_settings CASCADE')
    with pytest.raises(UniqueViolation):
        with connect(pg_dsn) as db:
            db.execute(MIGRATION.read_text())
