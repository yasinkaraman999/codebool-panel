"""Migration 012 + the persisted bridge allocator on a disposable PostgreSQL.

The `pg_dsn` fixture refuses to run unless CONTROL_TEST_DATABASE_URL names a
*_test database; every row below lives in a throwaway schema.
"""
from uuid import uuid4

import pytest
from psycopg import errors

from database import connect


def new_site(db, kind='node', state='ready'):
    site_id = str(uuid4())
    db.execute("INSERT INTO sites(id,domain,runtime,ram_mb,cpu_millis,kind,profile,state)"
               " VALUES(%s,%s,'docker',128,500,%s,'micro',%s)",
               (site_id, site_id[:8] + '.test', kind, state))
    return site_id


def test_migration_twelve_records_version_and_table(pg_dsn):
    with connect(pg_dsn) as db:
        assert db.execute('SELECT version FROM schema_migrations WHERE version=12').fetchone()
        assert db.execute("SELECT to_regclass('site_bridge_address') AS t").fetchone()['t'] \
            == 'site_bridge_address'


def test_bridge_address_shape_and_range(pg_dsn):
    with connect(pg_dsn) as db:
        rows = db.execute("SELECT column_name,data_type,is_nullable FROM information_schema.columns"
                          " WHERE table_schema=current_schema()"
                          " AND table_name='site_bridge_address'").fetchall()
    columns = {row['column_name']: row for row in rows}
    assert set(columns) == {'site_id', 'bridge', 'ip', 'created_at'}
    assert columns['ip']['data_type'] == 'inet'
    assert columns['site_id']['is_nullable'] == 'NO'
    with connect(pg_dsn) as db:
        site_id = new_site(db)
        for bad in ('172.30.0.1', '172.30.0.9', '172.30.0.251', '172.31.0.10'):
            with pytest.raises(errors.CheckViolation):
                with db.transaction():
                    db.execute('INSERT INTO site_bridge_address(site_id,ip) VALUES(%s,%s)',
                               (site_id, bad))


def test_bridge_ip_is_unique_and_cascades(pg_dsn):
    with connect(pg_dsn) as db:
        first, second = new_site(db), new_site(db)
        db.execute("INSERT INTO site_bridge_address(site_id,ip) VALUES(%s,'172.30.0.10')",
                   (first,))
        with pytest.raises(errors.UniqueViolation):
            with db.transaction():
                db.execute("INSERT INTO site_bridge_address(site_id,ip)"
                           " VALUES(%s,'172.30.0.10')", (second,))
        db.execute('DELETE FROM sites WHERE id=%s', (first,))
        assert db.execute('SELECT count(*) AS n FROM site_bridge_address').fetchone()['n'] == 0


def test_account_host_default_and_check(pg_dsn):
    with connect(pg_dsn) as db:
        site_id = new_site(db)
        row = db.execute("INSERT INTO site_databases(site_id,name,username,status)"
                         " VALUES(%s,'shop-db','shopdbuser','ready') RETURNING account_host",
                         (site_id,)).fetchone()
        assert row['account_host'] == 'localhost'
        for value in ('%', '172.30.0.%', '172.30.0.1', '172.30.0.9'):
            with pytest.raises(errors.CheckViolation):
                with db.transaction():
                    db.execute("INSERT INTO site_databases(site_id,name,username,status,account_host)"
                               " VALUES(%s,'odd-db','odduser','ready',%s)", (site_id, value))


def test_status_check_accepts_rotating(pg_dsn):
    with connect(pg_dsn) as db:
        site_id = new_site(db)
        db.execute("INSERT INTO site_databases(site_id,name,username,status,account_host)"
                   " VALUES(%s,'rot-db','rotuser','rotating','172.30.0.10')", (site_id,))
        with pytest.raises(errors.CheckViolation):
            with db.transaction():
                db.execute("INSERT INTO site_databases(site_id,name,username,status)"
                           " VALUES(%s,'bad-db','baduser','bogus')", (site_id,))
