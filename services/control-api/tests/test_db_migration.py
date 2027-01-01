"""Migration 007/008 on a disposable PostgreSQL: shape, constraints, cascade.

The `pg_dsn` fixture (conftest.py) applies migrations 001-008 into a throwaway
schema and refuses to run unless CONTROL_TEST_DATABASE_URL names a *_test
database, so this file never touches a live control plane.
"""
from uuid import uuid4

import psycopg
import pytest
from psycopg import errors

from database import connect


def new_site(db):
    site_id = str(uuid4())
    db.execute(
        "INSERT INTO sites(id,domain,runtime,ram_mb,cpu_millis,kind,profile,state)"
        " VALUES(%s,%s,'docker',128,500,'php','micro','ready')",
        (site_id, site_id[:8] + '.test'))
    return site_id


def new_database_row(db, site_id, name='shop-db', username='shopdbuser'):
    return db.execute(
        "INSERT INTO site_databases(site_id,name,username,status)"
        " VALUES(%s,%s,%s,'provisioning') RETURNING *", (site_id, name, username)).fetchone()


def test_migrations_record_version_seven(pg_dsn):
    with connect(pg_dsn) as db:
        assert db.execute("SELECT version FROM schema_migrations WHERE version=7").fetchone()
        assert db.execute("SELECT to_regclass('site_databases') AS t").fetchone()['t'] == 'site_databases'


def test_columns_types_and_defaults(pg_dsn):
    with connect(pg_dsn) as db:
        rows = db.execute(
            "SELECT column_name,data_type,is_nullable,column_default FROM information_schema.columns"
            " WHERE table_schema=current_schema() AND table_name='site_databases'").fetchall()
    columns = {row['column_name']: row for row in rows}
    assert set(columns) == {'id', 'site_id', 'name', 'username', 'charset', 'status',
                            'created_at', 'created_by', 'deleted_at', 'last_error',
                            'account_host', 'write_locked', 'remote_enabled'}
    # Migration 066 adds the DB size-limit write lock flag.
    assert columns['write_locked']['column_default'] == 'false'
    # Migration 012 adds the account host: localhost (PHP) or an exact IP.
    assert columns['account_host']['column_default'] == "'localhost'::text"
    assert columns['id']['data_type'] == 'uuid'
    assert 'gen_random_uuid()' in columns['id']['column_default']
    # sites.id is text in migration 001; a uuid FK would have failed to apply.
    assert columns['site_id']['data_type'] == 'text'
    assert columns['created_by']['data_type'] == 'uuid'
    assert columns['charset']['column_default'] == "'utf8mb4'::text"
    assert columns['status']['is_nullable'] == 'NO'
    assert columns['created_at']['is_nullable'] == 'NO'
    assert columns['deleted_at']['is_nullable'] == 'YES'
    assert columns['last_error']['is_nullable'] == 'YES'


def test_foreign_key_cascades_and_targets_sites(pg_dsn):
    with connect(pg_dsn) as db:
        fk = db.execute(
            "SELECT confrelid::regclass::text AS target, confdeltype"
            " FROM pg_constraint WHERE conrelid='site_databases'::regclass AND contype='f'").fetchone()
        assert fk['target'] == 'sites'
        assert fk['confdeltype'] == 'c'
        site_id = new_site(db)
        new_database_row(db, site_id)
        db.execute("DELETE FROM sites WHERE id=%s", (site_id,))
        assert db.execute("SELECT count(*) AS n FROM site_databases").fetchone()['n'] == 0


def test_site_index_exists(pg_dsn):
    with connect(pg_dsn) as db:
        names = {row['indexname'] for row in db.execute(
            "SELECT indexname FROM pg_indexes WHERE tablename='site_databases'")}
    assert 'site_databases_site' in names


def test_insert_defaults_and_generated_uuid(pg_dsn):
    with connect(pg_dsn) as db:
        site_id = new_site(db)
        row = new_database_row(db, site_id)
        assert row['charset'] == 'utf8mb4'
        assert row['status'] == 'provisioning'
        assert row['created_at'] is not None
        assert row['deleted_at'] is None
        assert row['last_error'] is None
        assert str(row['id']) != ''
        assert row['id'].version == 4


def test_unique_name_and_username_across_live_sites(pg_dsn):
    with connect(pg_dsn) as db:
        first, second = new_site(db), new_site(db)
        new_database_row(db, first)
        with pytest.raises(errors.UniqueViolation):
            with db.transaction():
                new_database_row(db, second, name='shop-db', username='other-user')
        with pytest.raises(errors.UniqueViolation):
            with db.transaction():
                new_database_row(db, second, name='other-db', username='shopdbuser')


def test_soft_deleted_name_is_reusable(pg_dsn):
    """Migration 008: the partial index only covers rows whose status<>'deleted'."""
    with connect(pg_dsn) as db:
        site_id = new_site(db)
        new_database_row(db, site_id, name='shop-db', username='shopdbuser')
        db.execute("UPDATE site_databases SET status='deleted', deleted_at=now()"
                   " WHERE name='shop-db'")
        # Reusing both the name and the account is now allowed.
        new_database_row(db, site_id, name='shop-db', username='shopdbuser')
        # The deleted row is still present, and a second live claim collides.
        assert db.execute("SELECT count(*) AS n FROM site_databases WHERE name='shop-db'").fetchone()['n'] == 2
        with pytest.raises(errors.UniqueViolation):
            with db.transaction():
                new_database_row(db, site_id, name='shop-db', username='third-user')


def test_migration_eight_replaced_hard_uniques(pg_dsn):
    with connect(pg_dsn) as db:
        versions = {row['version'] for row in db.execute('SELECT version FROM schema_migrations')}
        assert 8 in versions
        constraints = {row['conname'] for row in db.execute(
            "SELECT conname FROM pg_constraint WHERE conrelid='site_databases'::regclass AND contype='u'")}
        assert not constraints & {'site_databases_name_key', 'site_databases_username_key'}
        indexes = {row['indexname'] for row in db.execute(
            "SELECT indexname FROM pg_indexes WHERE tablename='site_databases'")}
        assert {'site_databases_name_live', 'site_databases_username_live'} <= indexes


@pytest.mark.parametrize('name,username,status', [
    ('shop-db', 'shopdbuser', 'bogus'),
    ('Shop-db', 'shopdbuser', 'ready'),
    ('shop_db', 'shopdbuser', 'ready'),
    ('shop-db', 'shop.db', 'ready'),
    ('ab', 'shopdbuser', 'ready'),
])
def test_check_constraints(pg_dsn, name, username, status):
    with connect(pg_dsn) as db:
        site_id = new_site(db)
        with pytest.raises(errors.CheckViolation):
            with db.transaction():
                db.execute("INSERT INTO site_databases(site_id,name,username,status)"
                           " VALUES(%s,%s,%s,%s)", (site_id, name, username, status))


def test_foreign_key_rejects_unknown_site(pg_dsn):
    with connect(pg_dsn) as db:
        with pytest.raises(errors.ForeignKeyViolation):
            with db.transaction():
                new_database_row(db, '99999999-9999-4999-8999-999999999999')
