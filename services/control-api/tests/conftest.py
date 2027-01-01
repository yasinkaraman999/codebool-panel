import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1]))

import os
from uuid import uuid4

# Deterministic admission envelope for every test (the real default derives
# from the host's RAM/CPU; tests fill exactly 512 MiB / 1000 milliCPU).
os.environ.setdefault('CONTROL_ADMISSION_RAM_MB', '512')
os.environ.setdefault('CONTROL_ADMISSION_CPU_MILLIS', '1000')
# The post-create DNS/mail bootstrap runs in a thread in production; tests
# switch it off and exercise it explicitly (test_domain_bootstrap).
os.environ.setdefault('CONTROL_DOMAIN_BOOTSTRAP', 'off')
# Disk measurement calls the root site helper; tests inject a fake measurer.
os.environ.setdefault('CONTROL_DISK_MEASURE', 'off')
os.environ.setdefault('CONTROL_SUSPEND_APPLY', 'off')
os.environ.setdefault('CONTROL_OVERUSE_CHECK', 'off')
os.environ.setdefault('CONTROL_BILLING_CHECK', 'off')
import pytest
from psycopg import sql
from database import connect, migrate


@pytest.fixture(autouse=True)
def _backup_state_dir(tmp_path_factory, monkeypatch):
    # Incremental chain state (snar files, chains.json) must never default to
    # /var/lib/cloudpanel-backup in tests.
    monkeypatch.setenv('CLOUDPANEL_BACKUP_STATE_DIR', str(tmp_path_factory.mktemp('backup-state')))
    monkeypatch.setenv('CLOUDPANEL_BACKUP_TIMER_DROPIN',
                       str(tmp_path_factory.mktemp('timer') / 'schedule.conf'))


@pytest.fixture(autouse=True)
def _db_admission_lock(tmp_path_factory, monkeypatch):
    import db_helper
    monkeypatch.setattr(db_helper, 'ADMISSION_LOCK',
                        str(tmp_path_factory.mktemp('lock') / 'db-create.lock'))


@pytest.fixture
def pg_dsn():
    base = os.getenv('CONTROL_TEST_DATABASE_URL')
    if not base:
        pytest.skip('Set CONTROL_TEST_DATABASE_URL to an isolated test database owner DSN')
    # Never touch production: enforce an explicit test DB name before any mutations.
    with connect(base) as db:
        name = db.execute('SELECT current_database() AS name').fetchone()['name']
        if not name.endswith('_test'):
            pytest.fail('Test database name must end in _test')
        # citext is referenced later in migration 021's multi-statement batch;
        # keep the type in public so every schema sees it via search_path.
        row = db.execute("SELECT extnamespace::regnamespace::text AS ns"
                         " FROM pg_extension WHERE extname='citext'").fetchone()
        if not row:
            db.execute('CREATE EXTENSION citext SCHEMA public')
        elif row['ns'] != 'public':
            db.execute('ALTER EXTENSION citext SET SCHEMA public')
        schema = 'test_' + uuid4().hex
        db.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(schema)))
    from psycopg.conninfo import make_conninfo
    dsn = make_conninfo(base, options='-c search_path='+schema+',public')
    with connect(dsn) as db:
        migrate(db)
    yield dsn
    with connect(base) as db:
        db.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(schema)))


# Isolated schema for the PHP version tests. Migration 021 installs citext and
# uses it in the same multi-statement batch, so the type must exist in public
# before the schema migration runs. Kept separate from pg_dsn so existing tests
# keep their exact search_path.
@pytest.fixture
def phpver_dsn():
    from phpver_db import prepare, cleanup
    base = os.getenv('CONTROL_TEST_DATABASE_URL')
    if not base:
        pytest.skip('Set CONTROL_TEST_DATABASE_URL to an isolated test database owner DSN')
    dsn, schema = prepare(base)
    try:
        yield dsn
    finally:
        cleanup(base, schema)
