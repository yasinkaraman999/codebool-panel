"""Migration 030: version columns, plan-default trigger and audit table."""
from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from psycopg.errors import CheckViolation

from database import connect

MIGRATION = Path(__file__).resolve().parents[1] / 'migrations' / '030_php_versions.sql'


def site(db, domain='ver030.test', subscription=None):
    site_id = str(uuid4())
    db.execute("INSERT INTO sites(id,domain,runtime,ram_mb,cpu_millis,kind,profile,"
               "state,subscription_id) VALUES(%s,%s,'php-fpm',128,250,'php',"
               "'micro','ready',%s)", (site_id, domain, subscription))
    return site_id


def insert_settings(db, site_id, **extra):
    columns = ('site_id,max_children,memory_limit_mb,upload_max_filesize_mb,'
               'post_max_size_mb,tasks_max,cpu_millis,memory_max_mb')
    values = (site_id, 4, 256, 8, 10, 32, 250, 512)
    if extra:
        keys = ','.join(extra)
        params = ','.join(['%s'] * len(extra))
        db.execute('INSERT INTO site_php_settings(' + columns + ',' + keys + ') '
                   'VALUES(%s,%s,%s,%s,%s,%s,%s,%s,' + params + ')',
                   values + tuple(extra.values()))
    else:
        db.execute('INSERT INTO site_php_settings(' + columns + ') '
                   'VALUES(%s,%s,%s,%s,%s,%s,%s,%s)', values)
    return db.execute('SELECT * FROM site_php_settings WHERE site_id=%s',
                      (site_id,)).fetchone()


def test_migration_twenty_nine_is_recorded_and_idempotent(phpver_dsn):
    with connect(phpver_dsn) as db:
        assert db.execute('SELECT version FROM schema_migrations WHERE version=30').fetchone()
        db.execute(MIGRATION.read_text())
        assert db.execute('SELECT count(*) AS n FROM schema_migrations'
                          ' WHERE version=30').fetchone()['n'] == 1


def test_version_columns_and_defaults(phpver_dsn):
    with connect(phpver_dsn) as db:
        cols = {row['column_name']: row for row in db.execute(
            "SELECT column_name,column_default,is_nullable FROM information_schema.columns"
            " WHERE table_name='site_php_settings'").fetchall()}
        assert cols['php_version']['column_default'] == "'8.3'::text"
        assert cols['php_version']['is_nullable'] == 'NO'
        assert 'php_version_previous' in cols
        assert 'php_version_updated_at' in cols
        site_id = site(db)
        row = insert_settings(db, site_id)
        assert row['php_version'] == '8.3'
        assert row['php_version_updated_at'] is not None


@pytest.mark.parametrize('value', ['8', '8.3.1', 'abc', '8.3; rm -rf /', ''])
def test_version_format_is_enforced(phpver_dsn, value):
    with connect(phpver_dsn) as db:
        site_id = site(db)
        with pytest.raises(CheckViolation):
            insert_settings(db, site_id, php_version=value)


def test_previous_version_format_is_enforced(phpver_dsn):
    with connect(phpver_dsn) as db:
        site_id = site(db)
        with pytest.raises(CheckViolation):
            insert_settings(db, site_id, php_version_previous='../../etc')


def test_plan_default_is_applied_by_trigger(phpver_dsn):
    with connect(phpver_dsn) as db:
        sub_id = str(uuid4())
        db.execute('INSERT INTO subscriptions(id,plan_key,limits)'
                   " VALUES(%s,'micro',%s)", (sub_id, '{"php_version":"8.5"}'))
        site_id = site(db, subscription=sub_id)
        row = insert_settings(db, site_id)
        assert row['php_version'] == '8.5'


def test_plan_with_unknown_version_falls_back_to_default(phpver_dsn):
    with connect(phpver_dsn) as db:
        sub_id = str(uuid4())
        db.execute('INSERT INTO subscriptions(id,plan_key,limits)'
                   " VALUES(%s,'micro',%s)", (sub_id, '{"php_version":"9.9"}'))
        site_id = site(db, subscription=sub_id)
        row = insert_settings(db, site_id)
        assert row['php_version'] == '8.3'


def test_plan_version_list_does_not_pick_arbitrarily(phpver_dsn):
    with connect(phpver_dsn) as db:
        sub_id = str(uuid4())
        db.execute('INSERT INTO subscriptions(id,plan_key,limits)'
                   " VALUES(%s,'micro',%s)", (sub_id, '{"php_versions":["8.1","8.2"]}'))
        site_id = site(db, subscription=sub_id)
        row = insert_settings(db, site_id)
        assert row['php_version'] == '8.3'


def test_explicit_non_default_version_wins_over_trigger(phpver_dsn):
    with connect(phpver_dsn) as db:
        sub_id = str(uuid4())
        db.execute('INSERT INTO subscriptions(id,plan_key,limits)'
                   " VALUES(%s,'micro',%s)", (sub_id, '{"php_version":"8.5"}'))
        site_id = site(db, subscription=sub_id)
        row = insert_settings(db, site_id, php_version='8.2')
        assert row['php_version'] == '8.2'


def test_audit_event_table_cascades(phpver_dsn):
    with connect(phpver_dsn) as db:
        site_id = site(db, domain='ver030-event.test')
        db.execute("INSERT INTO site_php_version_events(site_id,from_version,"
                   "to_version,status,detail) VALUES(%s,'8.3','8.4','succeeded',%s)",
                   (site_id, '{"health":true}'))
        assert db.execute('SELECT count(*) AS n FROM site_php_version_events'
                          ' WHERE site_id=%s', (site_id,)).fetchone()['n'] == 1
        db.execute('DELETE FROM sites WHERE id=%s', (site_id,))
        assert db.execute('SELECT count(*) AS n FROM site_php_version_events'
                          ' WHERE site_id=%s', (site_id,)).fetchone()['n'] == 0


@pytest.mark.parametrize('status', ['ok', 'running', 'unknown'])
def test_audit_status_is_constrained(phpver_dsn, status):
    with connect(phpver_dsn) as db:
        site_id = site(db, domain='ver030-status-' + status + '.test')
        with pytest.raises(CheckViolation):
            db.execute("INSERT INTO site_php_version_events(site_id,to_version,status)"
                       ' VALUES(%s,%s,%s)', (site_id, '8.4', status))


def test_audit_detail_is_bounded(phpver_dsn):
    with connect(phpver_dsn) as db:
        site_id = site(db, domain='ver030-detail.test')
        with pytest.raises(CheckViolation):
            db.execute("INSERT INTO site_php_version_events(site_id,to_version,status,detail)"
                       ' VALUES(%s,%s,%s,%s)', (site_id, '8.4', 'failed',
                                                '{"x":"' + 'a' * 5000 + '"}'))
