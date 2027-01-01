"""Migration 013: per-site WAF flag, event aggregation table and indexes."""
from pathlib import Path

import pytest
from psycopg.errors import CheckViolation, UniqueViolation

from database import connect

MIGRATION = Path(__file__).resolve().parents[1] / 'migrations' / '013_waf.sql'
INSERT = ("INSERT INTO waf_events(mode,rule_id,uri,host,count) "
          "VALUES(%s,%s,%s,%s,%s)")


def test_migration_thirteen_is_recorded(pg_dsn):
    with connect(pg_dsn) as db:
        assert db.execute('SELECT version FROM schema_migrations WHERE version=13').fetchone()
        assert db.execute("SELECT to_regclass('waf_events') AS t").fetchone()['t'] == 'waf_events'


def test_sites_waf_disabled_column_and_default(pg_dsn):
    with connect(pg_dsn) as db:
        rows = db.execute(
            "SELECT column_name,data_type,is_nullable,column_default"
            " FROM information_schema.columns"
            " WHERE table_schema=current_schema() AND table_name='sites'").fetchall()
        columns = {row['column_name']: row for row in rows}
        assert columns['waf_disabled']['data_type'] == 'boolean'
        assert columns['waf_disabled']['is_nullable'] == 'NO'
        assert columns['waf_disabled']['column_default'] == 'false'
        assert db.execute("SELECT waf_disabled FROM sites WHERE id='php-demo'").fetchone()['waf_disabled'] is False


def test_waf_events_shape_indexes_and_unique_key(pg_dsn):
    with connect(pg_dsn) as db:
        columns = {row['column_name']: row for row in db.execute(
            "SELECT column_name,data_type,is_nullable FROM information_schema.columns"
            " WHERE table_schema=current_schema() AND table_name='waf_events'")}
        assert {'id', 'mode', 'rule_id', 'uri', 'host', 'count', 'last_seen'} <= set(columns)
        assert columns['count']['data_type'] == 'bigint'
        indexes = {row['indexname'] for row in db.execute(
            "SELECT indexname FROM pg_indexes WHERE schemaname=current_schema()")}
        assert {'waf_events_last_seen', 'waf_events_rule', 'waf_events_host',
                'waf_events_unique'} <= indexes
        assert db.execute(
            "SELECT count(*) AS n FROM pg_constraint"
            " WHERE conname='waf_events_unique'"
            " AND connamespace=current_schema()::regnamespace"
        ).fetchone()['n'] == 1


def test_unique_key_and_upsert_accumulate(pg_dsn):
    with connect(pg_dsn) as db:
        db.execute(INSERT, ('detection', '942100', '/?id=1', 'app.test', 1))
    with pytest.raises(UniqueViolation):
        with connect(pg_dsn) as db:
            db.execute(INSERT, ('detection', '942100', '/?id=1', 'app.test', 1))
    with connect(pg_dsn) as db:
        db.execute(
            'INSERT INTO waf_events(mode,rule_id,uri,host,count)'
            ' VALUES(%s,%s,%s,%s,%s)'
            ' ON CONFLICT (mode,rule_id,uri,host) DO UPDATE SET'
            ' count=waf_events.count+EXCLUDED.count',
            ('detection', '942100', '/?id=1', 'app.test', 4))
        assert db.execute(
            "SELECT count FROM waf_events WHERE rule_id='942100'").fetchone()['count'] == 5


def test_checks_reject_bad_mode_rule_and_negative_count(pg_dsn):
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute(INSERT, ('block', '942100', '/', 'a.test', 1))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute(INSERT, ('detection', 'abc', '/', 'a.test', 1))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute(INSERT, ('detection', '942100', '/', 'a.test', -1))


def test_second_apply_fails_on_the_version_insert(pg_dsn):
    with connect(pg_dsn) as db:
        db.execute('DROP TABLE waf_events CASCADE')
        db.execute('ALTER TABLE sites DROP COLUMN waf_disabled')
    with pytest.raises(UniqueViolation):
        with connect(pg_dsn) as db:
            db.execute(MIGRATION.read_text())
