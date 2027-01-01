"""Short-lived PostgreSQL transactions; schema changes run only via admin CLI."""
import os
import time
from pathlib import Path
import psycopg
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.rows import dict_row


# The control plane runs small multi-join queries over tiny tables. The
# planner's row estimates for those tables exceed the JIT threshold, and JIT
# compilation alone cost 0.6-3 s per /sites and /jobs request in production
# (2026-11-25) while execution took ~15 ms. JIT never pays off here.
SESSION_OPTIONS = '-c jit=off'
FULL = ('remaining connection slots', 'too many clients', 'too many connections')
FULL_RETRIES = 16


def with_session_options(dsn):
    """Append SESSION_OPTIONS to the DSN's own `options` (e.g. a test
    search_path) instead of replacing them."""
    params = conninfo_to_dict(dsn)
    current = params.get('options') or ''
    if 'jit=' not in current:
        params['options'] = (current + ' ' + SESSION_OPTIONS).strip()
    return make_conninfo('', **params)


def connect(dsn=None):
    dsn = dsn or os.getenv('CONTROL_DATABASE_URL') or Path(os.getenv('CONTROL_DATABASE_FILE', '/etc/cloudpanel-control/database')).read_text().strip()
    # PostgreSQL takes few connections on purpose (small server, max_connections
    # 20). When a page load and the jobs meet, wait for a free one, not a 500.
    for attempt in range(FULL_RETRIES + 1):
        try:
            return psycopg.connect(with_session_options(dsn), row_factory=dict_row, connect_timeout=5)
        except psycopg.OperationalError as error:
            if attempt == FULL_RETRIES or not any(text in str(error) for text in FULL):
                raise
            time.sleep(.25)


def serialize(db):
    # Single development control plane: serialize quota/user/ownership/job admission
    # transactions across connections, including CLI. Never hold across helpers.
    db.execute('SELECT pg_advisory_xact_lock(74182001)')


def migrate(db):
    serialize(db)
    db.execute('CREATE TABLE IF NOT EXISTS schema_migrations(version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())')
    versions = {r['version'] for r in db.execute('SELECT version FROM schema_migrations')}
    for path in sorted((Path(__file__).parent / 'migrations').glob('[0-9]*.sql')):
        if int(path.name.split('_')[0]) not in versions:
            db.execute(path.read_text())
