"""Migration 071: mail_rbl_checks and the mailbox-restore jobs index.

The static block runs anywhere; the DB-backed block needs
CONTROL_TEST_DATABASE_URL (pg_dsn fixture, self-skips locally).
"""
import re
from pathlib import Path

import pytest
from psycopg.errors import CheckViolation

from database import connect
import mail_rbl

MIGRATION = (Path(__file__).resolve().parents[1] / 'migrations'
             / '071_mail_ops.sql')


def test_migration_071_shape():
    text = MIGRATION.read_text()
    assert 'CREATE TABLE IF NOT EXISTS mail_rbl_checks' in text
    assert "CHECK (trigger IN ('timer','manual'))" in text
    assert "CHECK (status IN ('clean','listed','partial','error'))" in text
    assert 'CHECK (listed >= 0)' in text
    assert 'CHECK (error IS NULL OR length(error) <= 64)' in text
    assert ('CREATE INDEX IF NOT EXISTS mail_rbl_checks_checked'
            ' ON mail_rbl_checks(checked_at DESC)' in text)
    assert 'CREATE INDEX IF NOT EXISTS jobs_restore_mailbox_created' in text
    assert 'ON jobs(created_at DESC)' in text
    assert "WHERE operation = 'restore-mailbox';" in text
    assert ("IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi')"
            in text)
    assert ('GRANT SELECT, INSERT, UPDATE, DELETE ON mail_rbl_checks'
            ' TO controlapi;' in text)
    assert ('GRANT USAGE, SELECT ON SEQUENCE mail_rbl_checks_id_seq'
            ' TO controlapi;' in text)
    assert ('INSERT INTO schema_migrations(version) VALUES (71)'
            ' ON CONFLICT (version) DO NOTHING;' in text)


# ---------------------------------------------------------------- PostgreSQL

def test_migration_071_is_recorded_and_objects_exist(pg_dsn):
    with connect(pg_dsn) as db:
        versions = {row['version'] for row in db.execute(
            'SELECT version FROM schema_migrations WHERE version IN (70,71)')}
        assert versions == {70, 71}
        table = db.execute(
            "SELECT to_regclass('mail_rbl_checks') AS t").fetchone()['t']
        assert table is not None
        indexes = {row['indexname']: row['indexdef'] for row in db.execute(
            'SELECT indexname,indexdef FROM pg_indexes'
            ' WHERE schemaname=current_schema()'
            " AND indexname IN ('mail_rbl_checks_checked',"
            " 'jobs_restore_mailbox_created')")}
        assert set(indexes) == {'mail_rbl_checks_checked',
                                'jobs_restore_mailbox_created'}
        assert 'checked_at DESC' in indexes['mail_rbl_checks_checked']
        restore = indexes['jobs_restore_mailbox_created']
        assert re.search(r'ON (?:[A-Za-z0-9_]+\.)?jobs USING btree \(created_at DESC\)',
                         restore)
        assert 'WHERE' in restore.upper()
        assert re.search(r"operation\s*=\s*'restore-mailbox'", restore)


def test_mail_rbl_checks_constraints(pg_dsn):
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO mail_rbl_checks(status) VALUES('bogus')")
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO mail_rbl_checks(status,trigger)"
                       " VALUES('clean','cron')")
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO mail_rbl_checks(status,listed)"
                       " VALUES('clean',-1)")


def test_rbl_store_and_latest_roundtrip(pg_dsn):
    ip = '192.0.2.10'
    results = [{'ip': ip, 'zone': zone['zone'], 'name': zone['name'],
                'result': 'clean', 'codes': []} for zone in mail_rbl.ZONES]
    status, listed, per_ip = mail_rbl.summarize(results)
    outcome = {'status': status, 'listed': listed, 'ips': [ip],
               'results': results, 'per_ip': per_ip, 'error': None}
    with connect(pg_dsn) as db:
        row = mail_rbl.store(db, outcome, 'timer')
        assert row['id'] is not None and row['checked_at'] is not None
        last = mail_rbl.latest(db)
        assert last is not None
        assert last['id'] == row['id']
        assert last['trigger'] == 'timer'
        assert last['status'] == 'clean'
        assert last['listed'] == 0
        assert last['error'] is None
        assert last['ips'] == [ip]
        assert last['results'] == results
        assert last['per_ip'] == [{'ip': ip, 'listed': [], 'complete': True}]
        db.execute('DELETE FROM mail_rbl_checks WHERE id=%s', (row['id'],))
