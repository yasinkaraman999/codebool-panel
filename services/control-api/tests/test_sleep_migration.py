"""Migration 009 on a disposable PostgreSQL: columns, checks, table, index, cascade.

The `pg_dsn` fixture (conftest.py) applies migrations 001-009 into a throwaway
schema and refuses to run unless CONTROL_TEST_DATABASE_URL names a *_test
database, so this file never touches a live control plane.
"""
from uuid import uuid4

import psycopg
import pytest
from psycopg import errors

from database import connect

SLEEP_COLUMNS = {'sleep_enabled', 'sleep_state', 'last_request_at', 'last_wake_at',
                 'last_sleep_at', 'wake_failures'}
EVENTS = ('wake_request', 'wake_ok', 'wake_fail', 'sleep', 'wake_skip', 'activity_flush')


def new_site(db, kind='node'):
    site_id = str(uuid4())
    db.execute(
        "INSERT INTO sites(id,domain,runtime,ram_mb,cpu_millis,kind,profile,state)"
        " VALUES(%s,%s,'docker',128,500,%s,'micro','ready')",
        (site_id, site_id[:8] + '.test', kind))
    return site_id


def constraint_definition(db, table, name):
    row = db.execute(
        "SELECT pg_get_constraintdef(oid) AS definition FROM pg_constraint"
        " WHERE conrelid=%s::regclass AND conname=%s", (table, name)).fetchone()
    return None if row is None else row['definition']


def index_definitions(db, table):
    return {row['indexname']: row['indexdef'] for row in db.execute(
        "SELECT indexname,indexdef FROM pg_indexes"
        " WHERE schemaname=current_schema() AND tablename=%s", (table,))}


def test_migration_nine_is_recorded(pg_dsn):
    with connect(pg_dsn) as db:
        assert db.execute("SELECT version FROM schema_migrations WHERE version=9").fetchone()
        assert db.execute("SELECT to_regclass('sleep_events') AS t").fetchone()['t'] == 'sleep_events'


def test_sites_columns_types_defaults_and_nullability(pg_dsn):
    with connect(pg_dsn) as db:
        rows = db.execute(
            "SELECT column_name,data_type,is_nullable,column_default"
            " FROM information_schema.columns"
            " WHERE table_schema=current_schema() AND table_name='sites'").fetchall()
    columns = {row['column_name']: row for row in rows}
    assert SLEEP_COLUMNS <= set(columns)
    assert columns['sleep_enabled']['data_type'] == 'boolean'
    assert columns['sleep_enabled']['is_nullable'] == 'NO'
    assert columns['sleep_enabled']['column_default'] == 'false'
    assert columns['sleep_state']['data_type'] == 'text'
    assert columns['sleep_state']['is_nullable'] == 'NO'
    assert columns['sleep_state']['column_default'] == "'awake'::text"
    assert columns['wake_failures']['data_type'] == 'integer'
    assert columns['wake_failures']['is_nullable'] == 'NO'
    assert columns['wake_failures']['column_default'] == '0'
    for name in ('last_request_at', 'last_wake_at', 'last_sleep_at'):
        assert columns[name]['data_type'] == 'timestamp with time zone'
        assert columns[name]['is_nullable'] == 'YES'
        assert columns[name]['column_default'] is None


def test_existing_sites_defaults_apply(pg_dsn):
    with connect(pg_dsn) as db:
        site_id = new_site(db)
        row = db.execute(
            "SELECT sleep_enabled,sleep_state,wake_failures,last_request_at"
            " FROM sites WHERE id=%s", (site_id,)).fetchone()
    assert row == {'sleep_enabled': False, 'sleep_state': 'awake',
                   'wake_failures': 0, 'last_request_at': None}


def test_sleep_state_check_rejects_unknown_values(pg_dsn):
    with connect(pg_dsn) as db:
        definition = constraint_definition(db, 'sites', 'sites_sleep_state_check')
        assert definition is not None
        for state in ('awake', 'sleeping', 'waking', 'error'):
            assert "'" + state + "'" in definition
        assert 'wake_failed' not in definition
        site_id = new_site(db)
        for state in ('awake', 'sleeping', 'waking', 'error'):
            db.execute("UPDATE sites SET sleep_state=%s WHERE id=%s", (state, site_id))
        with pytest.raises(errors.CheckViolation):
            with db.transaction():
                db.execute("UPDATE sites SET sleep_state='sleep' WHERE id=%s", (site_id,))


def test_kind_and_state_constraints_are_untouched(pg_dsn):
    with connect(pg_dsn) as db:
        kind = constraint_definition(db, 'sites', 'sites_kind_check')
        state = constraint_definition(db, 'sites', 'sites_state_check')
    assert kind is not None and 'dotnet' in kind and 'python' in kind
    assert 'sleep' not in kind
    assert state is not None and "'ready'" in state
    assert 'sleeping' not in state and 'waking' not in state


def test_sleep_events_shape(pg_dsn):
    with connect(pg_dsn) as db:
        rows = db.execute(
            "SELECT column_name,data_type,is_nullable,column_default"
            " FROM information_schema.columns"
            " WHERE table_schema=current_schema() AND table_name='sleep_events'").fetchall()
    columns = {row['column_name']: row for row in rows}
    assert set(columns) == {'id', 'site_id', 'event', 'detail', 'created_at'}
    assert columns['id']['data_type'] == 'uuid'
    assert 'gen_random_uuid()' in columns['id']['column_default']
    assert columns['site_id']['data_type'] == 'text'
    assert columns['site_id']['is_nullable'] == 'NO'
    assert columns['event']['is_nullable'] == 'NO'
    assert columns['detail']['is_nullable'] == 'YES'
    assert columns['created_at']['data_type'] == 'timestamp with time zone'
    assert columns['created_at']['is_nullable'] == 'NO'
    assert 'now()' in columns['created_at']['column_default']


def test_sleep_events_event_check_and_generated_id(pg_dsn):
    with connect(pg_dsn) as db:
        definition = constraint_definition(db, 'sleep_events', 'sleep_events_event_check')
        assert definition is not None
        for event in EVENTS:
            assert "'" + event + "'" in definition
        site_id = new_site(db)
        row = db.execute(
            "INSERT INTO sleep_events(site_id,event,detail) VALUES(%s,'wake_ok','x')"
            " RETURNING id,created_at", (site_id,)).fetchone()
        assert row['id'] is not None and row['created_at'] is not None
        with pytest.raises(errors.CheckViolation):
            with db.transaction():
                db.execute("INSERT INTO sleep_events(site_id,event) VALUES(%s,'bogus')",
                           (site_id,))


def test_sleep_events_foreign_key_cascades(pg_dsn):
    with connect(pg_dsn) as db:
        fk = db.execute(
            "SELECT confrelid::regclass::text AS target, confdeltype"
            " FROM pg_constraint WHERE conrelid='sleep_events'::regclass AND contype='f'").fetchone()
        assert fk['target'] == 'sites'
        assert fk['confdeltype'] == 'c'
        site_id = new_site(db)
        db.execute("INSERT INTO sleep_events(site_id,event) VALUES(%s,'sleep')", (site_id,))
        db.execute("INSERT INTO sleep_events(site_id,event) VALUES(%s,'wake_ok')", (site_id,))
        db.execute("DELETE FROM sites WHERE id=%s", (site_id,))
        assert db.execute("SELECT count(*) AS n FROM sleep_events").fetchone()['n'] == 0


def test_sleep_events_site_created_index_is_descending(pg_dsn):
    with connect(pg_dsn) as db:
        definition = index_definitions(db, 'sleep_events').get('sleep_events_site_created')
    assert definition is not None
    assert '(site_id, created_at DESC)' in definition


def test_foreign_key_rejects_unknown_site(pg_dsn):
    with connect(pg_dsn) as db:
        with pytest.raises(errors.ForeignKeyViolation):
            with db.transaction():
                db.execute("INSERT INTO sleep_events(site_id,event) VALUES(%s,'wake_ok')",
                           (str(uuid4()),))
