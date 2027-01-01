"""Isolated schema helper for the PHP version tests.

Migration 021 installs ``citext`` and uses it later in the same multi-statement
batch. PostgreSQL resolves every statement in that batch before executing the
extension install, so a fresh test schema needs the type to exist beforehand.
This helper prepares it per schema and drops the schema (and the extension it
owns) afterwards, without touching the shared ``pg_dsn`` fixture.
"""
from __future__ import annotations

import os
from uuid import uuid4

import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from database import connect, migrate


def prepare(base):
    with connect(base) as db:
        name = db.execute('SELECT current_database() AS name').fetchone()['name']
        if not name.endswith('_test'):
            pytest.fail('Test database name must end in _test')
    schema = 'phpver_' + uuid4().hex
    with connect(base) as db:
        db.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(schema)))
    # Migration 021 creates citext and then uses it in the same multi-statement
    # batch; PostgreSQL resolves the batch before the extension exists. Keep the
    # type in public and search it explicitly so every fresh schema sees it.
    with connect(base) as db:
        db.execute('DROP EXTENSION IF EXISTS citext CASCADE')
        db.execute('CREATE EXTENSION citext SCHEMA public')
    dsn = make_conninfo(base, options='-c search_path=' + schema + ',public')
    with connect(dsn) as db:
        migrate(db)
    return dsn, schema


def cleanup(base, schema):
    with connect(base) as db:
        db.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(schema)))


@pytest.fixture
def phpver_dsn():
    base = os.getenv('CONTROL_TEST_DATABASE_URL')
    if not base:
        pytest.skip('Set CONTROL_TEST_DATABASE_URL to an isolated test database owner DSN')
    dsn, schema = prepare(base)
    try:
        yield dsn
    finally:
        cleanup(base, schema)
