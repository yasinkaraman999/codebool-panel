#!/usr/bin/env bash
# Apply every migration to a throwaway database and assert the recorded schema
# version equals the highest migration file number.
#
# DSN: $CONTROL_TEST_DATABASE_URL, else $MIGRATE_CHECK_DATABASE_URL, else the
# local compose default. The DSN role needs CREATEDB; the database must not be
# production. The throwaway database is dropped afterwards.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

MIGRATE_DSN=${CONTROL_TEST_DATABASE_URL:-${MIGRATE_CHECK_DATABASE_URL:-postgresql://postgres:postgres@127.0.0.1:55477/cloudpanel_control_test}}

if [[ -n "${CLOUDPANEL_PYTHON:-}" ]]; then
  PY=$CLOUDPANEL_PYTHON
elif [[ -x services/control-api/.venv/bin/python ]]; then
  PY=services/control-api/.venv/bin/python
elif [[ -x .venv/bin/python ]]; then
  PY=.venv/bin/python
else
  PY=python3
fi

echo "migrate-check: using $MIGRATE_DSN" >&2
MIGRATE_ROOT=$ROOT MIGRATE_DSN=$MIGRATE_DSN "$PY" - <<'PY'
import os
import sys
from pathlib import Path

try:
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
except ImportError:
    sys.exit('migrate-check: psycopg missing; install services/control-api/requirements.txt')

root = Path(os.environ['MIGRATE_ROOT'])
base = os.environ['MIGRATE_DSN']
files = sorted((root / 'services/control-api/migrations').glob('[0-9]*.sql'))
if not files:
    sys.exit('migrate-check: no migrations found')

versions = [int(path.name.split('_', 1)[0]) for path in files]
head = max(versions)
missing = sorted(set(range(1, head + 1)) - set(versions))
if missing:
    print(f'migrate-check: warning: migration numbers not present yet: {missing}', file=sys.stderr)

name = f'cloudpanel_migrate_check_{os.getpid()}_test'


def maintenance_dsn():
    candidate = make_conninfo(base, dbname='postgres')
    try:
        with psycopg.connect(candidate, connect_timeout=10):
            return candidate
    except psycopg.Error:
        return base


admin_dsn = maintenance_dsn()
with psycopg.connect(admin_dsn, autocommit=True) as admin:
    admin.execute(sql.SQL('DROP DATABASE IF EXISTS {} WITH (FORCE)').format(sql.Identifier(name)))
    admin.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(name)))

try:
    dsn = make_conninfo(admin_dsn, dbname=name)
    with psycopg.connect(dsn, autocommit=True) as db:
        for path, version in zip(files, versions):
            db.execute(path.read_text())
            applied = db.execute('SELECT max(version) FROM schema_migrations').fetchone()[0]
            if applied != version:
                sys.exit(f'migrate-check: {path.name} recorded version {applied}, expected {version}')
        applied = db.execute('SELECT max(version) FROM schema_migrations').fetchone()[0]
        count = db.execute('SELECT count(*) FROM schema_migrations').fetchone()[0]
    if applied != head:
        sys.exit(f'migrate-check: schema version {applied} != head file number {head}')
    if count != len(files):
        sys.exit(f'migrate-check: {count} applied versions for {len(files)} files')
    print(f'migrate-check: OK {count} migrations, schema version {head} ({files[-1].name})')
finally:
    with psycopg.connect(admin_dsn, autocommit=True) as admin:
        admin.execute(sql.SQL('DROP DATABASE IF EXISTS {} WITH (FORCE)').format(sql.Identifier(name)))
PY
