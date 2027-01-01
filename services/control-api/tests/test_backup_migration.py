"""Migration 010: tables, constraints, indexes and double-apply behaviour."""
from pathlib import Path

import pytest
from psycopg import sql
from psycopg.errors import CheckViolation, ForeignKeyViolation, UniqueViolation

from database import connect

MIGRATION = Path(__file__).resolve().parents[1] / 'migrations' / '010_backups.sql'


def test_backup_tables_and_indexes_exist(pg_dsn):
    with connect(pg_dsn) as db:
        tables = {row['table_name'] for row in db.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema()")}
        assert {'backup_runs', 'backup_artifacts'} <= tables
        indexes = {row['indexname'] for row in db.execute(
            "SELECT indexname FROM pg_indexes WHERE schemaname=current_schema()")}
        assert {'backup_runs_started', 'backup_runs_one_active', 'backup_runs_snapshot'} <= indexes
        assert db.execute('SELECT version FROM schema_migrations WHERE version=10').fetchone()


def test_second_apply_fails_on_the_version_insert(pg_dsn):
    # Drop only the tables: the version row remains, so a second apply reaches
    # the trailing schema_migrations insert and must fail there.
    with connect(pg_dsn) as db:
        db.execute('DROP TABLE backup_artifacts, backup_runs CASCADE')
    with pytest.raises(UniqueViolation):
        with connect(pg_dsn) as db:
            db.execute(MIGRATION.read_text())


def test_only_one_active_run_is_allowed(pg_dsn):
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO backup_runs(id,status,trigger) VALUES"
                   "('00000000-0000-0000-0000-000000000001','queued','manual')")
    with pytest.raises(UniqueViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO backup_runs(id,status,trigger) VALUES"
                       "('00000000-0000-0000-0000-000000000002','running','schedule')")


def test_status_trigger_and_artifact_name_checks(pg_dsn):
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO backup_runs(id,status,trigger) VALUES"
                       "('00000000-0000-0000-0000-000000000003','unknown','manual')")
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO backup_runs(id,status,trigger) VALUES"
                       "('00000000-0000-0000-0000-000000000004','queued','cron')")
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO backup_runs(id,status,trigger) VALUES"
                   "('00000000-0000-0000-0000-000000000005','succeeded','manual')")
        db.execute("INSERT INTO backup_artifacts(run_id,name,kind,source,bytes,sha256) "
                   "VALUES('00000000-0000-0000-0000-000000000005','control-db.dump.zst',"
                   "'pg_dump','cloudpanel_control',1,%s)", ('a' * 64,))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO backup_artifacts(run_id,name,kind,source,bytes,sha256) "
                       "VALUES('00000000-0000-0000-0000-000000000005','../escape','pg_dump',"
                       "'x',1,%s)", ('a' * 64,))
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO backup_artifacts(run_id,name,kind,source,bytes,sha256) "
                       "VALUES('00000000-0000-0000-0000-000000000005','ok.name','pg_dump',"
                       "'x',1,'not-a-hash')")


def test_artifact_requires_an_existing_run(pg_dsn):
    with pytest.raises(ForeignKeyViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO backup_artifacts(run_id,name,kind,source,bytes,sha256) "
                       "VALUES('00000000-0000-0000-0000-000000000009','a.bin','tar','x',1,%s)",
                       ('b' * 64,))
