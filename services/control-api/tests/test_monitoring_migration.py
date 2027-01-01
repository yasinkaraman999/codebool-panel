"""Migration 011: alert tables, partial dedup index, ack audit and version."""
from pathlib import Path

import pytest
from psycopg.errors import CheckViolation, ForeignKeyViolation, UniqueViolation

from database import connect

MIGRATION = Path(__file__).resolve().parents[1] / 'migrations' / '011_monitoring.sql'
INSERT = ("INSERT INTO alerts (fingerprint,rule,severity,status,scope,summary) "
          "VALUES (%s,'disk_used','warning','open','host','Disk uyarısı')")


def test_alert_tables_and_indexes_exist(pg_dsn):
    with connect(pg_dsn) as db:
        tables = {row['table_name'] for row in db.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema()")}
        assert {'alerts', 'alert_ack'} <= tables
        indexes = {row['indexname'] for row in db.execute(
            "SELECT indexname FROM pg_indexes WHERE schemaname=current_schema()")}
        assert {'alerts_one_open', 'alerts_open_severity', 'alerts_site_opened',
                'alert_ack_alert', 'jobs_status_created'} <= indexes
        assert db.execute('SELECT version FROM schema_migrations WHERE version=11').fetchone()


def test_second_apply_fails_on_the_version_insert(pg_dsn):
    with connect(pg_dsn) as db:
        db.execute('DROP TABLE alert_ack, alerts CASCADE')
        db.execute('DROP INDEX jobs_status_created')
    with pytest.raises(UniqueViolation):
        with connect(pg_dsn) as db:
            db.execute(MIGRATION.read_text())


def test_one_open_row_per_fingerprint_and_reopen_after_resolution(pg_dsn):
    with connect(pg_dsn) as db:
        db.execute(INSERT, ('a' * 16,))
    with pytest.raises(UniqueViolation):
        with connect(pg_dsn) as db:
            db.execute(INSERT, ('a' * 16,))
    with connect(pg_dsn) as db:
        db.execute("UPDATE alerts SET status='resolved',resolved_at=now() WHERE fingerprint=%s",
                   ('a' * 16,))
        db.execute(INSERT, ('a' * 16,))
        assert db.execute("SELECT count(*) AS n FROM alerts WHERE fingerprint=%s",
                          ('a' * 16,)).fetchone()['n'] == 2


def test_checks_reject_bad_rules_and_unresolved_timestamps(pg_dsn):
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO alerts (fingerprint,rule,severity,summary) "
                       "VALUES (%s,'Bad Rule','warning','x')", ('b' * 16,))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO alerts (fingerprint,rule,severity,summary) "
                       "VALUES (%s,'disk_used','notice','x')", ('b' * 16,))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO alerts (fingerprint,rule,severity,status,resolved_at,summary) "
                       "VALUES (%s,'disk_used','warning','open',now(),'x')", ('b' * 16,))
    with connect(pg_dsn) as db:
        row = db.execute("INSERT INTO alerts (fingerprint,rule,severity,summary,detail) "
                         "VALUES (%s,'disk_used','warning','x','{\"site\":\"ok\"}') "
                         "RETURNING id", ('b' * 16,)).fetchone()
        db.execute("INSERT INTO alert_ack(alert_id,note) VALUES(%s,'incident 42')", (row['id'],))
        db.execute('DELETE FROM alerts WHERE id=%s', (row['id'],))
        assert not db.execute('SELECT 1 FROM alert_ack WHERE alert_id=%s', (row['id'],)).fetchone()


def test_ack_requires_an_existing_alert(pg_dsn):
    with pytest.raises(ForeignKeyViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO alert_ack(alert_id) VALUES('00000000-0000-0000-0000-000000000009')")
