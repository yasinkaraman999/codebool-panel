"""Migration 014: settings/storage tables, bounds and cascade."""
from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from psycopg.errors import CheckViolation, ForeignKeyViolation

from database import connect

MIGRATION = Path(__file__).resolve().parents[1] / 'migrations' / '014_php_hardening.sql'
SITE = str(uuid4())


def test_migration_fourteen_is_recorded(pg_dsn):
    with connect(pg_dsn) as db:
        assert db.execute('SELECT version FROM schema_migrations WHERE version=14').fetchone()
        assert db.execute("SELECT to_regclass('site_php_settings') AS t").fetchone()['t'] == 'site_php_settings'
        assert db.execute("SELECT to_regclass('site_storage') AS t").fetchone()['t'] == 'site_storage'
    assert 'site_php_settings' in MIGRATION.read_text()


def test_settings_bounds_are_enforced(pg_dsn):
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO sites(id,domain,runtime,ram_mb,cpu_millis,kind,profile,state)"
                   " VALUES(%s,'migration-php.test','php-fpm',128,250,'php','micro','ready')", (SITE,))
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO site_php_settings(site_id,max_children,memory_limit_mb,"
                   "upload_max_filesize_mb,post_max_size_mb,tasks_max,cpu_millis,memory_max_mb)"
                   " VALUES(%s,4,256,8,10,32,250,512)", (SITE,))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute('UPDATE site_php_settings SET cpu_millis=5000 WHERE site_id=%s', (SITE,))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute('UPDATE site_php_settings SET memory_max_mb=128 WHERE site_id=%s', (SITE,))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute('UPDATE site_php_settings SET request_terminate_timeout=10 WHERE site_id=%s', (SITE,))


def test_storage_path_shape_and_cascade(pg_dsn):
    path = f"/home/ks{SITE.replace('-', '')[:18]}/storage"
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO sites(id,domain,runtime,ram_mb,cpu_millis,kind,profile,state)"
                   " VALUES(%s,'storage-php.test','php-fpm',128,250,'php','micro','ready')", (SITE,))
        db.execute("INSERT INTO site_storage(site_id,path,quota_mb) VALUES(%s,%s,512)",
                   (SITE, path))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("UPDATE site_storage SET path='/etc/passwd' WHERE site_id=%s", (SITE,))
    with connect(pg_dsn) as db:
        db.execute('DELETE FROM sites WHERE id=%s', (SITE,))
        assert not db.execute('SELECT 1 FROM site_storage WHERE site_id=%s', (SITE,)).fetchone()
        assert not db.execute('SELECT 1 FROM site_php_settings WHERE site_id=%s', (SITE,)).fetchone()


def test_settings_require_an_existing_site(pg_dsn):
    with pytest.raises(ForeignKeyViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO site_php_settings(site_id,max_children,memory_limit_mb,"
                       "upload_max_filesize_mb,post_max_size_mb,tasks_max,cpu_millis,memory_max_mb)"
                       " VALUES(%s,4,256,8,10,32,250,512)", (str(uuid4()),))



# ---------------------------------------------------------------- 014 repair

MIGRATIONS = Path(__file__).resolve().parents[1] / 'migrations'
FIX_SQL = MIGRATIONS / '016_php_hardening_fix.sql'


def test_migration_fourteen_truncates_the_uuid_to_eighteen_hex():
    text = MIGRATION.read_text()
    assert "'/home/ks' || replace(id, '-', '') || '/storage'" not in text
    assert "'/home/ks' || substr(replace(id, '-', ''), 1, 18) || '/storage'" in text


def test_sequence_001_to_016_seeds_an_existing_php_site(tmp_path):
    """A PHP site that already exists when 014 runs must get an 18-hex path."""
    import os

    from psycopg import sql as pgsql
    from psycopg.conninfo import make_conninfo

    base = os.getenv('CONTROL_TEST_DATABASE_URL')
    if not base:
        pytest.skip('Set CONTROL_TEST_DATABASE_URL to an isolated test database owner DSN')
    schema = 'mig016_' + uuid4().hex
    with connect(base) as db:
        name = db.execute('SELECT current_database() AS name').fetchone()['name']
        if not name.endswith('_test'):
            pytest.fail('Test database name must end in _test')
        db.execute(pgsql.SQL('CREATE SCHEMA {}').format(pgsql.Identifier(schema)))
    dsn = make_conninfo(base, options='-c search_path=' + schema)
    try:
        with connect(dsn) as db:
            for path in sorted(MIGRATIONS.glob('[0-9]*.sql')):
                if int(path.name.split('_', 1)[0]) >= 14:
                    break
                db.execute(path.read_text())
            db.execute("INSERT INTO sites(id,domain,runtime,ram_mb,cpu_millis,kind,profile,state)"
                       " VALUES(%s,'pre-014.test','php-fpm',128,250,'php','micro','ready')",
                       (SITE,))
            for name in ('014_php_hardening.sql', '015_waf_soak.sql',
                         '016_php_hardening_fix.sql'):
                db.execute((MIGRATIONS / name).read_text())
            expected = f"/home/ks{SITE.replace('-', '')[:18]}/storage"
            row = db.execute('SELECT path FROM site_storage WHERE site_id=%s',
                             (SITE,)).fetchone()
            assert row['path'] == expected
            assert row['path'].startswith('/home/ks') and row['path'].endswith('/storage')
            uuid_hex = row['path'][len('/home/ks'):-len('/storage')]
            assert len(uuid_hex) == 18 and int(uuid_hex, 16) >= 0
            assert db.execute('SELECT max(version) AS v FROM schema_migrations'
                              ).fetchone()['v'] == 16
            # Re-running 016 is a no-op and does not raise.
            db.execute('DELETE FROM schema_migrations WHERE version=16')
            db.execute(FIX_SQL.read_text())
            assert db.execute('SELECT path FROM site_storage WHERE site_id=%s',
                              (SITE,)).fetchone()['path'] == expected
            assert db.execute('SELECT version FROM schema_migrations WHERE version=16'
                              ).fetchone()['version'] == 16
    finally:
        with connect(base) as db:
            db.execute(pgsql.SQL('DROP SCHEMA {} CASCADE').format(pgsql.Identifier(schema)))
