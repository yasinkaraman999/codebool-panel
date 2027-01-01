"""Unit tests for db_helper: identifiers, argv allowlist, secrets, SQL, ordering.

The MariaDB/PostgreSQL process boundary is replaced with fakes so assertions can
be made about the exact argv and SQL the root helper would produce. The psql
transport is the exception on purpose: it is exercised through a shim that
implements psql's real interpolation rules (and, when a server is reachable, the
real `psql` binary), because a fake that accepted `-c` silently hid the fact
that psql never substitutes `:'var'` in command mode.
"""
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import textwrap
import time
import types
from pathlib import Path

import pytest

import db_helper

MIGRATION_007 = Path(db_helper.__file__).resolve().parent / 'migrations' / '007_site_databases.sql'

SITE = '11111111-1111-4111-8111-111111111111'
NAME = 'shop-db'
USER = 'shopdbuser'
PASSWORD = "Aa1!Bb2@Cc3#Dd4$Ee5%"


# A small stand-in for psql that reproduces the two rules this bug turned on:
#   * `:'var'` is substituted only for SQL read from stdin or a file, never for
#     `-c` (there the text goes to the server untouched, hence the syntax error);
#   * an unset variable is a hard failure, and ON_ERROR_STOP is always on.
# It prints the resolved SQL so a test can assert what psql would actually run.
PSQL_SHIM = textwrap.dedent('''
    import sys

    def fail(message, code=3):
        sys.stderr.write('psql: ' + message + '\\n')
        raise SystemExit(code)

    def main(argv):
        variables = {'ON_ERROR_STOP': '1'}
        command = None
        source = None
        index = 0
        while index < len(argv):
            arg = argv[index]
            if arg in ('-X', '--no-psqlrc', '-q', '--quiet', '-A', '--no-align',
                       '-t', '--tuples-only'):
                index += 1
            elif arg.startswith('--set='):
                key, _, value = arg[len('--set='):].partition('=')
                variables[key] = value
                index += 1
            elif arg in ('-v', '--set'):
                key, _, value = argv[index + 1].partition('=')
                variables[key] = value
                index += 2
            elif arg in ('-c', '--command'):
                command = argv[index + 1]
                index += 2
            elif arg.startswith('--command='):
                command = arg[len('--command='):]
                index += 1
            elif arg == '--file=-' or (arg in ('-f', '--file') and argv[index + 1] == '-'):
                source = 'stdin'
                index += 1 if arg == '--file=-' else 2
            elif arg == '-f-':
                source = 'stdin'
                index += 1
            elif arg.startswith('--dbname=') or (arg in ('-d', '--dbname')):
                index += 1 if arg.startswith('--dbname=') else 2
            else:
                fail('unrecognized option "' + arg + '"', 2)
        if command is not None:
            # Command mode: psql hands the string to the server as-is.
            if ":'" in command:
                fail('error: syntax error at or near ":"')
            sys.stdout.write(command)
            return 0
        if source != 'stdin':
            fail('no SQL input: pass --file=-', 2)
        sql = sys.stdin.read()
        out, index = [], 0
        while index < len(sql):
            if sql.startswith(":'", index):
                end = sql.find("'", index + 2)
                if end < 0:
                    fail('unterminated quoted string')
                name = sql[index + 2:end]
                if name not in variables:
                    fail('variable "' + name + '" is not set')
                out.append("'" + variables[name].replace("'", "''") + "'")
                index = end + 1
            elif sql.startswith('::', index):
                out.append('::')
                index += 2
            elif sql[index] == ':' and sql[index + 1:index + 2].isalpha():
                fail('raw variable interpolation is forbidden')
            else:
                out.append(sql[index])
                index += 1
        resolved = ''.join(out)
        if ":'" in resolved:
            fail('error: syntax error at or near ":"')
        sys.stdout.write(resolved)
        return 0

    raise SystemExit(main(sys.argv[1:]))
''').lstrip()


def run_shim(tmp_path, argv, stdin_text=''):
    """Execute the shim with the psql-level argv the helper built."""
    script = tmp_path / 'psql_shim.py'
    script.write_text(PSQL_SHIM)
    process = subprocess.run([sys.executable, str(script)] + list(argv),
                             input=stdin_text.encode(), capture_output=True, timeout=30)
    return process


def psql_level_argv(argv):
    """Strip `runuser -u postgres --` and the psql path itself."""
    assert argv[0] == db_helper.PG_RUNUSER and argv[3] == '--'
    assert argv[4] == db_helper.PG_PSQL
    return list(argv[5:])


def shim_command(argv, query):
    """Same argv but as psql `-c`: the transport defect this suite guards."""
    assert argv[-1] == '--file=-'
    return list(argv[:-1]) + ['-c', query]


@pytest.fixture(autouse=True)
def audit_tmp(tmp_path, monkeypatch):
    monkeypatch.setattr(db_helper, 'AUDIT_LOG', tmp_path / 'audit.log')
    # A panel host has an `adm` group a non-root test run cannot chown to.
    monkeypatch.setattr(db_helper, 'audit_group_id', lambda: None)


@pytest.fixture
def no_root(monkeypatch):
    monkeypatch.setattr(os, 'geteuid', lambda: 0)


def fake_stdin(payload):
    return types.SimpleNamespace(buffer=io.BytesIO(payload))


# --- identifier matrix -----------------------------------------------------

@pytest.mark.parametrize('value', ['abc', 'a-b-c', 'db1', 'a' + 'b' * 29,
                                   'x-9-y', 'a' * 31, 'abc-'])
def test_identifier_accepts_contract(value):
    assert db_helper.validate_identifier(value) == value


@pytest.mark.parametrize('value', ['', 'ab', 'Abc', 'a_b', 'a.b', '1abc', '-abc',
                                   'a b', 'a;drop', 'äbc', 'a' * 32,
                                   None, 7, ['abc']])
def test_identifier_rejects_everything_else(value):
    with pytest.raises(db_helper.InvalidInput):
        db_helper.validate_identifier(value)


@pytest.mark.parametrize('value', [SITE, 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'])
def test_site_id_accepts_canonical_uuid(value):
    assert db_helper.validate_site_id(value) == value


@pytest.mark.parametrize('value', ['php-demo', 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE',
                                   SITE + 'x', '', None])
def test_site_id_rejects_non_canonical(value):
    with pytest.raises(db_helper.InvalidInput):
        db_helper.validate_site_id(value)


# --- argv allowlist --------------------------------------------------------

def test_allowlist_accepts_only_the_five_exact_shapes():
    assert db_helper.validate_argv(['init-schema']) == ('init-schema', [])
    assert db_helper.validate_argv(['create', SITE, NAME, USER])[0] == 'create'
    assert db_helper.validate_argv(['delete', SITE, NAME])[1] == [SITE, NAME]
    assert db_helper.validate_argv(['list', SITE])[1] == [SITE]
    assert db_helper.validate_argv(['verify', SITE, NAME])[1] == [SITE, NAME]


@pytest.mark.parametrize('argv', [
    [], ['status'], ['shell'], ['create'], ['create', SITE, NAME],
    ['create', SITE, NAME, USER, 'extra'], ['init-schema', 'x'],
    ['list', '--all'], ['list', SITE, SITE], ['delete', SITE],
    ['verify', SITE], ['--help'], ['/bin/sh', '-c', 'id'],
    ['list', 'php-demo'], ['delete', 'not-a-uuid', NAME],
])
def test_allowlist_rejects_unknown_shapes(argv):
    with pytest.raises(db_helper.InvalidInput):
        db_helper.validate_argv(argv)


def test_exit_codes_are_distinct_and_mapped(monkeypatch, no_root, capsys):
    assert len({db_helper.EXIT_INTERNAL, db_helper.EXIT_INVALID,
                db_helper.EXIT_NOT_FOUND, db_helper.EXIT_CONFLICT}) == 4
    assert db_helper.main(['bogus']) == db_helper.EXIT_INVALID
    capsys.readouterr()
    monkeypatch.setattr(db_helper, 'list_rows',
                        lambda sid: (_ for _ in ()).throw(db_helper.NotFound('gone')))
    assert db_helper.main(['list', SITE]) == db_helper.EXIT_NOT_FOUND
    assert json.loads(capsys.readouterr().err)['code'] == 'not_found'


# --- psql transport: stdin + --set variables, never -c ---------------------
#
# psql substitutes `:'var'` only for SQL it reads from a file or stdin. The
# helper used `-c`, so every variable-bearing statement reached the server with
# the colon intact and failed with `syntax error at or near ":"`. These tests
# fix the transport at the boundary: argv shape, stdin payload, and a shim that
# enforces psql's interpolation rules.

def capture_transport(monkeypatch, response=''):
    """Capture the exact argv/stdin of the next psql call."""
    captured = {'argv': None, 'stdin': None}

    def fake_run(argv, stdin_text=None, timeout=90):
        captured['argv'] = list(argv)
        captured['stdin'] = stdin_text
        return response

    monkeypatch.setattr(db_helper, 'run', fake_run)
    return captured


def test_psql_argv_reads_the_statement_from_stdin():
    argv = db_helper.psql_argv((('name', NAME), ('site_id', SITE)))
    assert argv[0] == db_helper.PG_PSQL
    assert argv[-1] == '--file=-'
    assert '--set=ON_ERROR_STOP=1' in argv
    assert '--set=name=' + NAME in argv and '--set=site_id=' + SITE in argv
    assert '-c' not in argv and '--command' not in argv


def test_psql_sends_sql_on_stdin_and_keeps_it_out_of_argv(monkeypatch):
    seen = capture_transport(monkeypatch, response='ok\n')
    query = "SELECT :'name'"
    assert db_helper.psql(query, (('name', NAME),)) == 'ok'
    assert seen['stdin'] == query
    assert '--file=-' in seen['argv']
    assert seen['argv'][:4] == [db_helper.PG_RUNUSER, '-u', 'postgres', '--']
    assert '-c' not in seen['argv'] and '--command' not in seen['argv']
    assert query not in ' '.join(seen['argv'])


def test_psql_refuses_unexpected_variable_names():
    with pytest.raises(db_helper.InvalidInput):
        db_helper.psql_argv((('Bad-Name', 'x'),))


def test_psql_keeps_hostile_values_out_of_the_sql_text(monkeypatch):
    hostile = "x'; DROP TABLE site_databases; --"
    seen = capture_transport(monkeypatch, response="'x''; DROP TABLE site_databases; --'")
    db_helper.psql("SELECT :'name'", (('name', hostile),))
    assert seen['stdin'] == "SELECT :'name'"
    assert hostile not in seen['stdin']
    assert '--set=name=' + hostile in seen['argv']


def test_psql_failure_keeps_the_error_contract(monkeypatch):
    def failing_run(argv, stdin_text=None, timeout=90):
        raise db_helper.InternalError('psql: error: relation "site_databases" does not exist')

    monkeypatch.setattr(db_helper, 'run', failing_run)
    with pytest.raises(db_helper.InternalError):
        db_helper.psql("SELECT 1")


def test_shim_psql_resolves_every_reserve_variable(tmp_path, monkeypatch):
    transport = capture_transport(monkeypatch)
    assert db_helper.reserve(SITE, NAME, USER) is None
    process = run_shim(tmp_path, psql_level_argv(transport['argv']), transport['stdin'])
    assert process.returncode == 0, process.stderr.decode()
    resolved = process.stdout.decode()
    assert ":'" not in resolved
    assert resolved.lstrip().startswith('INSERT INTO site_databases')
    for value in (NAME, USER, SITE):
        assert "'" + value + "'" in resolved


def test_shim_psql_rejects_transport_that_uses_command_mode(tmp_path, monkeypatch):
    transport = capture_transport(monkeypatch)
    assert db_helper.reserve(SITE, NAME, USER) is None
    argv = shim_command(psql_level_argv(transport['argv']), transport['stdin'])
    process = run_shim(tmp_path, argv)
    assert process.returncode == 3
    assert b'syntax error at or near ":"' in process.stderr


def test_shim_psql_fails_when_a_variable_is_unset(tmp_path):
    process = run_shim(tmp_path, ['--file=-'], "SELECT :'site_id'")
    assert process.returncode == 3
    assert b'is not set' in process.stderr


def real_psql_argv(dsn, params=()):
    """The helper's psql argv retargeted at `dsn`, minus the runuser wrapper.

    db_helper.psql_argv() starts with the helper's own psql path and names its
    database; both are replaced so the statement runs where pg_dsn points.
    """
    psql = shutil.which('psql')
    if not psql:
        pytest.skip('psql binary not installed')
    argv = list(db_helper.psql_argv(params))
    argv[0] = psql
    return [('--dbname=' + dsn) if arg.startswith('--dbname=') else arg for arg in argv]


def real_psql(dsn, query, params=(), timeout=30):
    """Run `query` on the real server; failures surface as the helper's error."""
    process = subprocess.run(real_psql_argv(dsn, params), input=query.encode(),
                             capture_output=True, timeout=timeout)
    if process.returncode != 0:
        raise db_helper.InternalError(process.stderr.decode('utf-8', 'replace'))
    return process.stdout.decode('utf-8', 'replace').strip()


def test_real_psql_interpolates_stdin_variables_and_not_command_mode(pg_dsn):
    psql = shutil.which('psql')
    assert real_psql(pg_dsn, "SELECT :'site_id'", (('site_id', SITE),)) == SITE
    command_mode = subprocess.run([psql, pg_dsn, '-X', '-t', '-A', '-c',
                                   "SELECT :'site_id'"], capture_output=True, timeout=30)
    assert command_mode.returncode != 0
    assert b'syntax error at or near ":"' in command_mode.stderr


# --- status transitions against a real PostgreSQL -------------------------
# Migration 008 makes a name reusable: delete soft-deletes the row and the next
# create inserts a second row with the same name. Regressing set_status to a
# site_id+name predicate flipped both rows, so the create transition resurrected
# the deleted twin and the UPDATE failed on site_databases_name_live after
# MariaDB had already created the database and account.

@pytest.fixture
def pg_registry(pg_dsn, monkeypatch):
    """Route db_helper.psql() to the real server behind the pg_dsn schema."""
    if not shutil.which('psql'):
        pytest.skip('psql binary not installed')
    monkeypatch.setattr(db_helper, 'psql',
                        lambda query, params=(), timeout=30:
                        real_psql(pg_dsn, query, params, timeout))
    return pg_dsn


def seed_site(dsn):
    from uuid import uuid4
    from database import connect
    site_id = str(uuid4())
    with connect(dsn) as db:
        db.execute("INSERT INTO sites(id,domain,runtime,ram_mb,cpu_millis,kind,profile,state)"
                   " VALUES(%s,%s,'docker',128,500,'php','micro','ready')",
                   (site_id, site_id[:8] + '.test'))
    return site_id


def seed_reused_name(dsn, site_id, name=NAME, username=USER, live=True):
    """A soft-deleted twin, optionally plus the live row a new reserve() adds."""
    from database import connect
    with connect(dsn) as db:
        deleted = db.execute(
            "INSERT INTO site_databases(site_id,name,username,status,deleted_at)"
            " VALUES(%s,%s,%s,'deleted', now() - interval '1 day') RETURNING id::text",
            (site_id, name, username)).fetchone()['id']
        live_id = None
        if live:
            live_id = db.execute(
                "INSERT INTO site_databases(site_id,name,username,status)"
                " VALUES(%s,%s,%s,'provisioning') RETURNING id::text",
                (site_id, name, username + '2')).fetchone()['id']
    return deleted, live_id


def row_states(dsn, site_id, name=NAME):
    from database import connect
    with connect(dsn) as db:
        rows = db.execute("SELECT id::text AS id, status, deleted_at, last_error"
                          " FROM site_databases WHERE site_id=%s AND name=%s",
                          (site_id, name)).fetchall()
    return {row['id']: dict(row) for row in rows}


def test_create_transition_with_row_id_leaves_the_deleted_twin_alone(pg_registry):
    site_id = seed_site(pg_registry)
    deleted_id, live_id = seed_reused_name(pg_registry, site_id)
    before = row_states(pg_registry, site_id)

    db_helper.set_status(site_id, NAME, 'ready', row_id=live_id)

    after = row_states(pg_registry, site_id)
    assert after[live_id]['status'] == 'ready'
    assert after[live_id]['last_error'] is None
    assert after[deleted_id] == before[deleted_id]


def test_create_transition_without_row_id_still_updates_exactly_one_row(pg_registry):
    site_id = seed_site(pg_registry)
    deleted_id, live_id = seed_reused_name(pg_registry, site_id)
    before = row_states(pg_registry, site_id)

    # The scoped predicate is the fallback when no id crosses the verb.
    db_helper.set_status(site_id, NAME, 'ready')

    after = row_states(pg_registry, site_id)
    assert after[live_id]['status'] == 'ready'
    assert after[deleted_id] == before[deleted_id]


def test_delete_transition_only_touches_the_live_row(pg_registry):
    site_id = seed_site(pg_registry)
    deleted_id, live_id = seed_reused_name(pg_registry, site_id)
    before = row_states(pg_registry, site_id)

    db_helper.set_status(site_id, NAME, 'deleting', row_id=live_id)
    db_helper.set_status(site_id, NAME, 'deleted', row_id=live_id)

    after = row_states(pg_registry, site_id)
    assert after[live_id]['status'] == 'deleted'
    assert after[live_id]['deleted_at'] is not None
    assert after[deleted_id] == before[deleted_id]


def test_create_after_delete_reuses_the_name_end_to_end(pg_registry, monkeypatch):
    """create() -> delete -> create: reserve()+set_status() must not hit the index."""
    site_id = seed_site(pg_registry)
    deleted_id, _ = seed_reused_name(pg_registry, site_id, live=False)
    monkeypatch.setattr(db_helper, 'mariadb_exists', lambda n, u: (0, 0, 0))
    monkeypatch.setattr(db_helper, 'mysql', lambda sql: '')

    payload = db_helper.create(site_id, NAME, USER, PASSWORD)

    assert payload['status'] == 'ok'
    after = row_states(pg_registry, site_id)
    assert sorted(row['status'] for row in after.values()) == ['deleted', 'ready']
    assert after[deleted_id]['status'] == 'deleted'


def test_status_update_that_matches_no_live_row_is_a_conflict(pg_registry):
    from database import connect
    site_id = seed_site(pg_registry)
    deleted_id, live_id = seed_reused_name(pg_registry, site_id)
    before = row_states(pg_registry, site_id)
    with connect(pg_registry) as db:
        db.execute('DELETE FROM site_databases WHERE id=%s', (live_id,))

    with pytest.raises(db_helper.Conflict):
        db_helper.set_status(site_id, NAME, 'ready')

    after = row_states(pg_registry, site_id)
    assert list(after) == [deleted_id]
    assert after[deleted_id]['status'] == 'deleted'
    assert after[deleted_id]['deleted_at'] == before[deleted_id]['deleted_at']


def test_status_update_with_an_unrelated_row_id_is_a_conflict(pg_registry):
    site_id = seed_site(pg_registry)
    deleted_id, live_id = seed_reused_name(pg_registry, site_id)
    before = row_states(pg_registry, site_id)

    with pytest.raises(db_helper.Conflict):
        db_helper.set_status(site_id, NAME, 'ready',
                             row_id='22222222-2222-4222-8222-222222222222')

    assert row_states(pg_registry, site_id) == before


# --- stdin password handling ----------------------------------------------

def test_password_comes_from_json_object_on_stdin():
    assert db_helper.password_from_stream(io.BytesIO(
        json.dumps({'password': PASSWORD}).encode())) == PASSWORD


@pytest.mark.parametrize('payload', [
    b'', b'not json', b'[]', b'"x"',
    json.dumps({'password': PASSWORD, 'extra': 1}).encode(),
    json.dumps({'pass': PASSWORD}).encode(),
    json.dumps({'password': 'short'}).encode(),
    json.dumps({'password': 'A' * 15}).encode(),
    json.dumps({'password': 'A' * 129}).encode(),
    json.dumps({'password': 'has space in it 12345'}).encode(),
    json.dumps({'password': 'line\nbreak-in-password'}).encode(),
    b'{"password":"' + b'x' * db_helper.MAX_STDIN + b'"}',
])
def test_password_rejects_bad_stdin(payload):
    with pytest.raises(db_helper.InvalidInput):
        db_helper.password_from_stream(io.BytesIO(payload))


# --- create: secret never in argv/stdout/stderr ---------------------------

def test_create_keeps_password_out_of_argv_stdout_stderr(monkeypatch, no_root,
                                                         capsys, tmp_path):
    seen = {'argv': [], 'sql': []}
    monkeypatch.setattr(db_helper, 'site_row', lambda sid: {'kind': 'php', 'state': 'ready'})
    monkeypatch.setattr(db_helper, 'active_count', lambda sid: 0)
    monkeypatch.setattr(db_helper, 'plan_quota', lambda sid: None)
    monkeypatch.setattr(db_helper, 'conflicts', lambda n, u: [])
    monkeypatch.setattr(db_helper, 'mariadb_exists', lambda n, u: (0, 0, 0))
    monkeypatch.setattr(db_helper, 'reserve', lambda sid, n, u: 'row')
    monkeypatch.setattr(db_helper, 'set_status', lambda *a, **k: None)

    def fake_run(argv, stdin_text=None, timeout=90):
        seen['argv'].append(list(argv))
        seen['sql'].append(stdin_text or '')
        return ''

    monkeypatch.setattr(db_helper, 'run', fake_run)
    monkeypatch.setattr(db_helper, 'mysql_argv', lambda cnf: ['/usr/bin/mariadb',
                                                             '--defaults-file=' + cnf])
    monkeypatch.setattr(db_helper, 'defaults_file',
                        lambda: __import__('contextlib').nullcontext('/run/x.cnf'))
    monkeypatch.setattr(sys, 'stdin', fake_stdin(json.dumps({'password': PASSWORD}).encode()))

    assert db_helper.main(['create', SITE, NAME, USER]) == db_helper.EXIT_OK
    out, err = capsys.readouterr()
    assert json.loads(out)['status'] == 'ok'
    assert PASSWORD not in out and PASSWORD not in err
    for argv in seen['argv']:
        assert PASSWORD not in ' '.join(argv)
        assert '--password' not in argv and '-p' + PASSWORD not in argv
    assert PASSWORD in ''.join(seen['sql'])          # stdin/SQL only
    assert PASSWORD not in (tmp_path / 'audit.log').read_text()


def test_create_failure_scrubs_password_from_stderr(monkeypatch, no_root, capsys):
    calls = []

    def fake_run(argv, stdin_text=None, timeout=90):
        calls.append(stdin_text or '')
        if len(calls) == 1:
            raise db_helper.InternalError('ERROR 1064 near ' + PASSWORD)
        return ''

    monkeypatch.setattr(db_helper, 'site_row', lambda sid: {'kind': 'php'})
    monkeypatch.setattr(db_helper, 'active_count', lambda sid: 0)
    monkeypatch.setattr(db_helper, 'plan_quota', lambda sid: None)
    monkeypatch.setattr(db_helper, 'conflicts', lambda n, u: [])
    monkeypatch.setattr(db_helper, 'mariadb_exists', lambda n, u: (0, 0, 0))
    monkeypatch.setattr(db_helper, 'reserve', lambda sid, n, u: 'row')
    monkeypatch.setattr(db_helper, 'set_status', lambda *a, **k: None)
    monkeypatch.setattr(db_helper, 'run', fake_run)
    monkeypatch.setattr(db_helper, 'mysql_argv', lambda cnf: ['mariadb'])
    monkeypatch.setattr(db_helper, 'defaults_file',
                        lambda: __import__('contextlib').nullcontext('/run/x.cnf'))
    monkeypatch.setattr(sys, 'stdin', fake_stdin(json.dumps({'password': PASSWORD}).encode()))

    assert db_helper.main(['create', SITE, NAME, USER]) == db_helper.EXIT_INTERNAL
    out, err = capsys.readouterr()
    assert out == ''
    assert PASSWORD not in err and '[redacted]' in err
    assert json.loads(err)['code'] == 'internal'


# --- SQL construction ------------------------------------------------------

def test_create_sql_is_fully_validated_and_scoped():
    sql = db_helper.create_sql(NAME, USER, PASSWORD)
    assert 'CREATE DATABASE `' + NAME + '` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci' in sql
    assert sql.startswith("SET SESSION sql_mode = REPLACE(@@sql_mode, 'NO_BACKSLASH_ESCAPES', '')")
    assert "CREATE USER '" + USER + "'@'localhost' IDENTIFIED BY '" in sql
    assert "GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX," \
           " CREATE TEMPORARY TABLES, LOCK TABLES, REFERENCES, CREATE VIEW," \
           " SHOW VIEW, TRIGGER ON `" + NAME + "`.* TO '" + USER + "'@'localhost'" in sql
    assert 'ALL PRIVILEGES' not in sql.upper()
    for forbidden in ('GRANT OPTION', 'FILE', 'EXECUTE', 'EVENT', 'PROCESS'):
        assert forbidden not in sql.upper()
    assert '*' + '.*' not in sql.replace('`' + NAME + '`.*', '')
    assert sql.count('@\'localhost\'') == 2


def test_password_is_escaped_not_raw():
    tricky = "Aa1'Bb2\\Cc3\"Dd4%Ee5"
    db_helper.validate_password(tricky)
    sql = db_helper.create_sql(NAME, USER, tricky)
    assert tricky not in sql
    assert "Aa1\\'Bb2\\\\Cc3\\\"Dd4%Ee5" in sql


@pytest.mark.parametrize('name,user', [('x;DROP DATABASE mysql', USER),
                                       (NAME, 'u;--'), ('Bad', USER), (NAME, 'u')])
def test_ddl_refuses_unvalidated_identifiers(name, user):
    with pytest.raises(db_helper.InvalidInput):
        db_helper.create_sql(name, user, PASSWORD)
    with pytest.raises(db_helper.InvalidInput):
        db_helper.drop_sql(name, user)


def test_drop_sql_drops_user_before_database_and_never_grants():
    sql = db_helper.drop_sql(NAME, USER)
    assert sql.index('DROP USER') < sql.index('DROP DATABASE')
    assert 'GRANT' not in sql.upper()
    assert "IF EXISTS '" + USER + "'@'localhost'" in sql
    assert 'IF EXISTS `' + NAME + '`' in sql


def test_client_argv_and_dump_argv_carry_no_secret(monkeypatch):
    monkeypatch.setattr(db_helper, 'client', lambda: '/usr/bin/mariadb')
    monkeypatch.setattr(db_helper, 'dumper', lambda: '/usr/bin/mariadb-dump')
    mysql = db_helper.mysql_argv('/run/client-x.cnf')
    assert mysql[0] == db_helper.client()
    assert '--defaults-file=/run/client-x.cnf' in mysql
    assert not any('password' in arg.lower() for arg in mysql)

    dump = db_helper.dump_argv('/run/client-x.cnf', NAME, '/var/lib/cloudpanel-db-dumps/x.sql')
    assert '--defaults-file=/run/client-x.cnf' in dump
    assert '--result-file=/var/lib/cloudpanel-db-dumps/x.sql' in dump
    assert NAME == dump[-1]
    assert not any(PASSWORD in arg for arg in dump)


def test_mysql_ddl_travels_on_stdin_not_argv(monkeypatch):
    seen = capture_transport(monkeypatch, response='')
    monkeypatch.setattr(db_helper, 'defaults_file',
                        lambda: __import__('contextlib').nullcontext('/run/x.cnf'))
    monkeypatch.setattr(db_helper, 'client', lambda: '/usr/bin/mariadb')
    ddl = db_helper.create_sql(NAME, USER, PASSWORD)
    db_helper.mysql(ddl)
    assert seen['stdin'] == ddl
    for arg in seen['argv']:
        assert arg not in ('-e', '--execute', '-c', '--command')
        assert 'CREATE DATABASE' not in arg and PASSWORD not in arg


def test_defaults_file_rejects_untrusted_source(monkeypatch, tmp_path):
    source = tmp_path / 'mariadb-admin.cnf'
    source.write_text('[client]\nuser=root\npassword=x\n')
    os.chmod(source, 0o644)
    monkeypatch.setattr(db_helper, 'MASTER_CNF', source)
    monkeypatch.setattr(db_helper, 'WORK_DIR', tmp_path / 'run')
    with pytest.raises(db_helper.InternalError):
        with db_helper.defaults_file():
            pass


# --- dump before drop ------------------------------------------------------

def test_delete_without_database_skips_dump_but_still_drops(monkeypatch, tmp_path):
    order = []
    monkeypatch.setattr(db_helper, 'DUMP_DIR', tmp_path / 'dumps')
    monkeypatch.setattr(db_helper, 'prepare_dump_dir', lambda: None)
    monkeypatch.setattr(db_helper, 'database_row',
                        lambda sid, n: {'name': n, 'username': USER, 'status': 'failed'})
    monkeypatch.setattr(db_helper, 'mariadb_state',
                        lambda n, u: {'charset': '-', 'users': 0})
    monkeypatch.setattr(db_helper, 'set_status', lambda *a, **k: None)
    monkeypatch.setattr(db_helper, 'dump_database',
                        lambda n, target: order.append('dump'))
    monkeypatch.setattr(db_helper, 'mysql', lambda sql: 'DROP' in sql and order.append('drop') or '')

    result = db_helper.delete(SITE, NAME)
    assert result['dump'] is None
    assert order == ['drop']


# --- grant verification ----------------------------------------------------

GOOD_GRANTS = """GRANT USAGE ON *.* TO `shopdbuser`@`localhost` IDENTIFIED BY PASSWORD '*HASH'
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, CREATE TEMPORARY TABLES, LOCK TABLES, REFERENCES, CREATE VIEW, SHOW VIEW, TRIGGER ON `shop-db`.* TO `shopdbuser`@`localhost`"""


def test_grant_report_accepts_exact_scope():
    report = db_helper.grant_report(GOOD_GRANTS, NAME)
    assert report['ok'] is True
    assert report['db_grants'] == 1
    assert report['grant_option'] is False
    assert report['global_grants'] == 0


@pytest.mark.parametrize('extra', [
    'GRANT ALL PRIVILEGES ON `shop-db`.* TO `shopdbuser`@`localhost` WITH GRANT OPTION',
    'GRANT SELECT ON *.* TO `shopdbuser`@`localhost`',
])
def test_grant_report_rejects_grant_option_and_global(extra):
    report = db_helper.grant_report(GOOD_GRANTS + '\n' + extra, NAME)
    assert report['ok'] is False


def test_grant_report_rejects_wrong_database():
    assert db_helper.grant_report(GOOD_GRANTS.replace('shop-db', 'other-db'), NAME)['ok'] is False


def test_verify_accepts_consistent_state(monkeypatch, no_root, capsys):
    monkeypatch.setattr(db_helper, 'database_row',
                        lambda sid, n: {'name': n, 'username': USER, 'status': 'ready'})
    monkeypatch.setattr(db_helper, 'mariadb_state',
                        lambda n, u: {'charset': 'utf8mb4', 'users': 1})
    monkeypatch.setattr(db_helper, 'mysql', lambda sql: GOOD_GRANTS)
    assert db_helper.main(['verify', SITE, NAME]) == db_helper.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload['consistent'] is True and payload['status'] == 'ok'


def test_verify_reports_inconsistency_as_conflict(monkeypatch, no_root, capsys):
    monkeypatch.setattr(db_helper, 'database_row',
                        lambda sid, n: {'name': n, 'username': USER, 'status': 'ready'})
    monkeypatch.setattr(db_helper, 'mariadb_state',
                        lambda n, u: {'charset': 'latin1', 'users': 1})
    monkeypatch.setattr(db_helper, 'mysql', lambda sql: GOOD_GRANTS)
    assert db_helper.main(['verify', SITE, NAME]) == db_helper.EXIT_CONFLICT
    out, _ = capsys.readouterr()
    payload = json.loads(out)
    assert payload['consistent'] is False and payload['status'] == 'inconsistent'


def test_verify_missing_database_is_not_found_through_the_shim(tmp_path, monkeypatch,
                                                               no_root, capsys):
    """Absent database -> NotFound / exit 3, never "no result" / exit 1.

    The registry read is a scalar subquery, so psql prints one row (the SQL
    NULL sentinel) instead of zero rows. The shim resolves the real statement
    and proves the variables still travel as psql variables.
    """
    captured = capture_transport(monkeypatch, response='null')
    assert db_helper.main(['verify', SITE, NAME]) == db_helper.EXIT_NOT_FOUND
    out, err = capsys.readouterr()
    assert out == ''
    assert json.loads(err)['code'] == 'not_found'
    assert 'coalesce((SELECT' in captured['stdin']
    process = run_shim(tmp_path, psql_level_argv(captured['argv']), captured['stdin'])
    assert process.returncode == 0, process.stderr.decode()
    resolved = process.stdout.decode()
    assert ":'" not in resolved
    assert "'" + NAME + "'" in resolved and "'" + SITE + "'" in resolved


def test_site_row_missing_is_not_found(monkeypatch):
    captured = capture_transport(monkeypatch, response='null')
    with pytest.raises(db_helper.NotFound):
        db_helper.site_row(SITE)
    assert 'coalesce((SELECT' in captured['stdin']


def test_verify_mismatched_grants_is_conflict(monkeypatch, no_root, capsys):
    monkeypatch.setattr(db_helper, 'database_row',
                        lambda sid, n: {'name': n, 'username': USER, 'status': 'ready'})
    monkeypatch.setattr(db_helper, 'mariadb_state',
                        lambda n, u: {'charset': 'utf8mb4', 'users': 1})
    monkeypatch.setattr(db_helper, 'mysql',
                        lambda sql: GOOD_GRANTS.replace('ON `shop-db`.*', 'ON *.*'))
    assert db_helper.main(['verify', SITE, NAME]) == db_helper.EXIT_CONFLICT
    payload = json.loads(capsys.readouterr().out)
    assert payload['consistent'] is False and payload['global_grants'] == 1


def test_verify_unexpected_failure_stays_internal(monkeypatch, no_root, capsys):
    def failing_run(*args, **kwargs):
        raise db_helper.InternalError('psql transport failed')

    monkeypatch.setattr(db_helper, 'run', failing_run)
    assert db_helper.main(['verify', SITE, NAME]) == db_helper.EXIT_INTERNAL
    assert json.loads(capsys.readouterr().err)['code'] == 'internal'


# --- reserve: migration-derived NOT NULL coverage --------------------------
#
# Migration 007 declares status as NOT NULL without a default, but the old
# reserve() INSERT omitted it, so every real create failed with a NOT NULL
# violation while these tests stayed green. These tests read the migration
# instead of hardcoding the column list, then inspect the statement reserve()
# really sends.

def _split_top_level(text):
    parts, depth, start = [], 0, 0
    for index, char in enumerate(text):
        if char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
        elif char == ',' and depth == 0:
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    return [part.strip() for part in parts if part.strip()]


def migration_columns():
    body = MIGRATION_007.read_text().split('CREATE TABLE site_databases (', 1)[1]
    body = body.split('\n);', 1)[0]
    return {definition.split()[0].lower(): definition for definition in _split_top_level(body)}


def required_columns():
    """NOT NULL columns without a DEFAULT: the caller must supply every one."""
    return {name for name, definition in migration_columns().items()
            if 'NOT NULL' in definition.upper() and 'DEFAULT' not in definition.upper()}


def capture_reserve_statement(monkeypatch):
    captured = capture_transport(monkeypatch, response='reserved-id\n')
    assert db_helper.reserve(SITE, NAME, USER) == 'reserved-id'
    return captured['stdin']


def insert_columns(query):
    head = query.split('INSERT INTO site_databases(', 1)[1].split(')', 1)[0]
    return [column.strip() for column in head.split(',')]


def select_values(query):
    return _split_top_level(query.split('SELECT ', 1)[1].split(' FROM ', 1)[0])


def test_reserve_provides_every_required_migration_column(monkeypatch):
    required = required_columns()
    # Guards the parser itself: a broken parse would make this test vacuous.
    assert {'site_id', 'name', 'username', 'status'} <= required
    assert 'charset' not in required and 'created_at' not in required
    query = capture_reserve_statement(monkeypatch)
    missing = sorted(required - set(insert_columns(query)))
    assert not missing, 'reserve() omits NOT NULL columns: ' + ', '.join(missing)


def test_reserve_sets_status_to_a_migration_allowed_initial_value(monkeypatch):
    query = capture_reserve_statement(monkeypatch)
    columns, values = insert_columns(query), select_values(query)
    assert len(columns) == len(values)
    assigned = dict(zip(columns, values))
    assert 'status' in assigned, 'reserve() does not set the NOT NULL status column'
    allowed = re.findall(r"'([a-z]+)'", migration_columns()['status'])
    assert allowed, 'could not parse the status CHECK list from migration 007'
    assert assigned['status'].strip().strip("'") in allowed
    assert assigned['status'].strip() == "'provisioning'"
    # The reservation must stay a single statement under one lock/transaction.
    assert query.count('INSERT INTO') == 1 and ';' not in query


def test_reserve_runs_through_the_psql_transport_on_postgres(pg_dsn, tmp_path, monkeypatch):
    """End to end: reserve() -> argv/stdin -> shim-rendered SQL -> real server."""
    from database import connect

    transport = capture_transport(monkeypatch)
    assert db_helper.reserve(SITE, NAME, USER) is None
    process = run_shim(tmp_path, psql_level_argv(transport['argv']), transport['stdin'])
    assert process.returncode == 0, process.stderr.decode()
    rendered = process.stdout.decode()
    assert ":'" not in rendered

    with connect(pg_dsn) as db:
        db.execute(
            "INSERT INTO sites(id,domain,runtime,ram_mb,cpu_millis,kind,profile,state)"
            " VALUES(%s,%s,'docker',128,500,'php','micro','ready')",
            (SITE, 'reserve-transport.test'))
        row = db.execute(rendered).fetchone()
        assert row is not None, 'reserve() matched no php site'
        stored = db.execute("SELECT name,username,status,charset FROM site_databases"
                            " WHERE id=%s", (row['id'],)).fetchone()
    assert stored == {'name': NAME, 'username': USER, 'status': 'provisioning',
                      'charset': 'utf8mb4'}


# --- MariaDB batch output: --raw and the tab-bearing state row -------------
#
# `--batch` alone escapes a tab inside a value as the two characters `\t`, so
# the single-column CONCAT row that mariadb_state() reads arrived as
# `utf8mb4\t1` (eleven bytes, no real tab) and split into one field. These
# tests drive a shim `mariadb` that reproduces the real client's output rules,
# because the previous suite monkeypatched mariadb_state and never saw the bytes.

MARIADB_SHIM = textwrap.dedent(r'''
    import os
    import sys

    def fail(message, code=1):
        sys.stderr.write('ERROR: ' + message + '\n')
        raise SystemExit(code)

    def escape(value):
        return value.replace('\\', '\\\\').replace('\t', '\\t').replace('\n', '\\n')

    def main(argv):
        raw = False
        batch = False
        for arg in argv[1:]:
            if arg in ('--raw', '-r'):
                raw = True
            elif arg in ('--batch', '-B'):
                batch = True
            elif arg in ('--skip-column-names', '-N'):
                continue
            elif arg.startswith('--defaults-file=') or arg.startswith('--default-character-set='):
                continue
            else:
                fail('unrecognized option "' + arg + '"', 2)
        if not batch:
            fail('shim only implements --batch output', 2)
        sql = sys.stdin.read()
        log = os.environ.get('MARIADB_SHIM_LOG')
        if log:
            kind = 'state' if 'DEFAULT_CHARACTER_SET_NAME' in sql else 'ddl'
            with open(log, 'a', encoding='utf-8') as handle:
                handle.write(kind + '\n')
        if 'DEFAULT_CHARACTER_SET_NAME' not in sql:
            return 0
        # One column: CONCAT(charset, '\t', count), exactly as the server emits it.
        value = 'utf8mb4' + '\t' + '1'
        if not raw:
            value = escape(value)
        sys.stdout.write(value + '\n')
        return 0

    raise SystemExit(main(sys.argv[1:]))
''').lstrip()


def install_mariadb_shim(tmp_path, monkeypatch):
    """Put a mariadb shim in tmp_path, on PATH, and make client() select it."""
    script = tmp_path / 'mariadb'
    script.write_text('#!' + sys.executable + '\n' + MARIADB_SHIM)
    script.chmod(0o755)
    log = tmp_path / 'mariadb-shim.log'
    monkeypatch.setattr(db_helper, 'CLIENTS', (str(script),))
    monkeypatch.setattr(db_helper, 'defaults_file',
                        lambda: __import__('contextlib').nullcontext('/run/x.cnf'))
    env = dict(db_helper.ENV)
    env['PATH'] = str(tmp_path) + ':' + env['PATH']
    env['MARIADB_SHIM_LOG'] = str(log)
    monkeypatch.setattr(db_helper, 'ENV', env)
    return log


def test_mysql_argv_asks_for_unconverted_batch_output(monkeypatch):
    monkeypatch.setattr(db_helper, 'client', lambda: '/usr/bin/mariadb')
    argv = db_helper.mysql_argv('/run/x.cnf')
    assert '--batch' in argv and '--raw' in argv
    assert '--skip-column-names' in argv
    assert argv.index('--raw') == argv.index('--batch') + 1


def test_parse_state_row_splits_only_on_real_tabs():
    assert db_helper.parse_state_row('utf8mb4\t1\n') == {'charset': 'utf8mb4', 'users': 1}
    assert db_helper.parse_state_row('-\t0\n') == {'charset': '-', 'users': 0}
    assert db_helper.parse_state_row('') == {'charset': '-', 'users': 0}
    assert db_helper.parse_state_row('\n\r\n') == {'charset': '-', 'users': 0}
    with pytest.raises(db_helper.InternalError) as exc:
        db_helper.parse_state_row('utf8mb4\\t1\n')
    message = str(exc.value)
    assert 'expected 2 fields, got 1' in message
    assert 'utf8mb4' not in message and '\\t' not in message


def test_shim_state_parses_with_raw(tmp_path, monkeypatch):
    install_mariadb_shim(tmp_path, monkeypatch)
    assert db_helper.mariadb_state(NAME, USER) == {'charset': 'utf8mb4', 'users': 1}


def test_shim_state_without_raw_fails_loudly_instead_of_crashing(tmp_path, monkeypatch):
    install_mariadb_shim(tmp_path, monkeypatch)
    original = db_helper.mysql_argv
    monkeypatch.setattr(db_helper, 'mysql_argv',
                        lambda cnf: [arg for arg in original(cnf) if arg != '--raw'])
    with pytest.raises(db_helper.InternalError) as exc:
        db_helper.mariadb_state(NAME, USER)
    assert not isinstance(exc.value, ValueError)
    message = str(exc.value)
    assert 'Malformed MariaDB state: expected 2 fields, got 1' in message
    assert 'utf8mb4' not in message


def test_secure_dump_rejects_empty_dump(monkeypatch):
    class FakeStat:
        st_mode = stat.S_IFREG | 0o600
        st_uid = 0
        st_size = 0

    class FakePath:
        def __init__(self, size):
            self._size = size

        def lstat(self):
            return FakeStat()

        def stat(self):
            fake = FakeStat()
            fake.st_size = self._size
            return fake

    monkeypatch.setattr(db_helper.os, 'chmod', lambda *args: None)
    with pytest.raises(db_helper.InternalError):
        db_helper.secure_dump(FakePath(0))
    db_helper.secure_dump(FakePath(64))


# --- rotate: in-place password change -------------------------------------
#
# `rotate` reuses the create contract (password on stdin JSON, identifiers
# revalidated) but only issues ALTER USER; the account and grants stay put.

def rotate_env(monkeypatch, exists=(1, 1, 1), row=None):
    seen = {'argv': [], 'sql': []}
    monkeypatch.setattr(db_helper, 'database_row',
                        lambda sid, n: row or {'name': n, 'username': USER,
                                               'status': 'ready', 'charset': 'utf8mb4'})
    monkeypatch.setattr(db_helper, 'mariadb_exists', lambda n, u: exists)

    def fake_run(argv, stdin_text=None, timeout=90):
        seen['argv'].append(list(argv))
        seen['sql'].append(stdin_text or '')
        return ''

    monkeypatch.setattr(db_helper, 'run', fake_run)
    monkeypatch.setattr(db_helper, 'mysql_argv', lambda cnf: ['/usr/bin/mariadb'])
    monkeypatch.setattr(db_helper, 'defaults_file',
                        lambda: __import__('contextlib').nullcontext('/run/x.cnf'))
    monkeypatch.setattr(sys, 'stdin', fake_stdin(json.dumps({'password': PASSWORD}).encode()))
    return seen


def test_rotate_is_in_the_argv_allowlist():
    assert db_helper.validate_argv(['rotate', SITE, NAME]) == ('rotate', [SITE, NAME])
    assert db_helper.validate_argv(['prune-dumps']) == ('prune-dumps', [])
    for argv in (['rotate', SITE], ['rotate', SITE, NAME, USER],
                 ['rotate', 'php-demo', NAME], ['prune-dumps', SITE]):
        with pytest.raises(db_helper.InvalidInput):
            db_helper.validate_argv(argv)


def test_rotate_happy_path_alters_only_the_user(monkeypatch, no_root, capsys):
    seen = rotate_env(monkeypatch)
    assert db_helper.main(['rotate', SITE, NAME]) == db_helper.EXIT_OK
    out, err = capsys.readouterr()
    payload = json.loads(out)
    assert payload == {'status': 'ok', 'name': NAME, 'user': USER,
                       'account_host': 'localhost'}
    assert err == ''
    sql = ''.join(seen['sql'])
    assert "ALTER USER '" + USER + "'@'localhost' IDENTIFIED BY" in sql
    for forbidden in ('CREATE ', 'DROP ', 'GRANT '):
        assert forbidden not in sql
    assert sql.count('@\'localhost\'') == 1


@pytest.mark.parametrize('exists', [(0, 0, 1), (1, 0, 1), (0, 1, 1)])
def test_rotate_missing_database_or_user_is_not_found(monkeypatch, no_root,
                                                      capsys, exists):
    rotate_env(monkeypatch, exists=exists)
    assert db_helper.main(['rotate', SITE, NAME]) == db_helper.EXIT_NOT_FOUND
    out, err = capsys.readouterr()
    assert out == ''
    assert json.loads(err)['code'] == 'not_found'


def test_rotate_missing_registry_row_is_not_found(monkeypatch, no_root, capsys):
    def missing(sid, n):
        raise db_helper.NotFound('Database not found')

    monkeypatch.setattr(db_helper, 'database_row', missing)
    monkeypatch.setattr(sys, 'stdin', fake_stdin(json.dumps({'password': PASSWORD}).encode()))
    assert db_helper.main(['rotate', SITE, NAME]) == db_helper.EXIT_NOT_FOUND
    assert json.loads(capsys.readouterr().err)['code'] == 'not_found'


def test_rotate_password_never_reaches_argv_stdout_or_audit(monkeypatch, no_root,
                                                            capsys, tmp_path):
    seen = rotate_env(monkeypatch)
    assert db_helper.main(['rotate', SITE, NAME]) == db_helper.EXIT_OK
    out, err = capsys.readouterr()
    assert PASSWORD in ''.join(seen['sql'])          # stdin/SQL only
    for argv in seen['argv']:
        assert PASSWORD not in ' '.join(argv)
        assert '--password' not in argv
    assert PASSWORD not in out and PASSWORD not in err
    audit_text = (tmp_path / 'audit.log').read_text()
    assert PASSWORD not in audit_text
    assert '"verb":"rotate"' in audit_text


def test_rotate_failure_scrubs_password_from_stderr(monkeypatch, no_root, capsys):
    rotate_env(monkeypatch)

    def failing_run(argv, stdin_text=None, timeout=90):
        raise db_helper.InternalError('ERROR 1064 near ' + PASSWORD)

    monkeypatch.setattr(db_helper, 'run', failing_run)
    assert db_helper.main(['rotate', SITE, NAME]) == db_helper.EXIT_INTERNAL
    out, err = capsys.readouterr()
    assert out == ''
    assert PASSWORD not in err and '[redacted]' in err


def test_rotate_sql_revalidates_identifiers():
    with pytest.raises(db_helper.InvalidInput):
        db_helper.rotate_sql('u;--', PASSWORD)
    with pytest.raises(db_helper.InvalidInput):
        db_helper.rotate_sql(USER, 'short')


# --- dump retention --------------------------------------------------------
#
# Dumps are `<site>-<db>-<stamp>.sql`. Policy: removable when older than 30
# days or ranked beyond the newest 10; never deleted while younger than 24
# hours. One generation of rotation is all the helper itself performs.

def make_dump(directory, age, site=SITE, name=NAME, suffix=''):
    when = time.time() - age
    stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(when))
    path = directory / (site + '-' + name + '-' + stamp + suffix + '.sql')
    path.write_text('dump\n')
    os.utime(path, (when, when))
    return path


def test_prune_retention_matrix(monkeypatch, tmp_path):
    dumps = tmp_path / 'dumps'
    dumps.mkdir()
    monkeypatch.setattr(db_helper, 'DUMP_DIR', dumps)

    # 12 dumps all older than 24h but younger than 30 days: the two oldest are
    # over the newest-10 limit, everything else stays.
    recent = [make_dump(dumps, 2 * 86400 + index * 60) for index in range(12)]
    report = db_helper.prune_dumps()
    assert report == {'pruned': 2, 'retained': 10, 'expired': 0, 'excess': 2}
    assert not recent[10].exists() and not recent[11].exists()
    assert all(path.exists() for path in recent[:10])

    # Age limit: a 40-day dump goes even when it is the only one for its DB.
    old = make_dump(dumps, 40 * 86400, name='legacy-db')
    fresh = make_dump(dumps, 5 * 86400, name='legacy-db')
    report = db_helper.prune_dumps(site_id=SITE, name='legacy-db')
    assert report['expired'] == 1 and report['pruned'] == 1
    assert not old.exists() and fresh.exists()


def test_prune_never_deletes_a_dump_younger_than_24h(monkeypatch, tmp_path):
    dumps = tmp_path / 'dumps'
    dumps.mkdir()
    monkeypatch.setattr(db_helper, 'DUMP_DIR', dumps)
    # 12 dumps, all 2 hours old: two exceed the newest-10 limit but the 24h
    # guard forbids removing them.
    young = [make_dump(dumps, 7200 + index * 60) for index in range(12)]
    report = db_helper.prune_dumps()
    assert report == {'pruned': 0, 'retained': 12, 'expired': 0, 'excess': 0}
    assert all(path.exists() for path in young)


def test_prune_ignores_foreign_files_and_other_scopes(monkeypatch, tmp_path):
    dumps = tmp_path / 'dumps'
    dumps.mkdir()
    monkeypatch.setattr(db_helper, 'DUMP_DIR', dumps)
    other_site = '22222222-2222-4222-8222-222222222222'
    foreign = dumps / 'notes.txt'
    foreign.write_text('keep\n')
    old = make_dump(dumps, 40 * 86400)
    other_old = make_dump(dumps, 40 * 86400, site=other_site, name='other-db')

    report = db_helper.prune_dumps(SITE, NAME)
    assert report['pruned'] == 1
    assert not old.exists()
    assert other_old.exists() and foreign.exists()

    report = db_helper.prune_dumps()
    assert report['pruned'] == 1
    assert not other_old.exists()
    assert foreign.exists()


def test_prune_dumps_verb_reports_counts(monkeypatch, no_root, capsys, tmp_path):
    dumps = tmp_path / 'dumps'
    dumps.mkdir()
    monkeypatch.setattr(db_helper, 'DUMP_DIR', dumps)
    old = make_dump(dumps, 40 * 86400)
    kept = make_dump(dumps, 3600)
    assert db_helper.main(['prune-dumps']) == db_helper.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload['pruned'] == 1 and payload['retained'] == 1
    assert not old.exists() and kept.exists()


def test_audit_log_is_0640_and_one_line_json(tmp_path, monkeypatch):
    log = tmp_path / 'audit.log'
    monkeypatch.setattr(db_helper, 'AUDIT_LOG', log)
    db_helper.audit('list', outcome='ok', site_id=SITE)
    text = log.read_text()
    assert text.endswith('\n') and text.count('\n') == 1
    assert json.loads(text)['verb'] == 'list'
    assert stat.S_IMODE(log.stat().st_mode) == 0o640


def test_audit_long_detail_writes_valid_json_and_truncates_safely(tmp_path, monkeypatch):
    """A detail longer than MAX_LOG used to be sliced after serialisation,
    which cut the closing brace and left an unparseable line."""
    log = tmp_path / 'audit.log'
    monkeypatch.setattr(db_helper, 'AUDIT_LOG', log)
    detail = 'x' * 2000

    db_helper.audit('create', outcome='internal', site_id=SITE, detail=detail)

    text = log.read_text()
    assert text.endswith('\n') and text.count('\n') == 1
    assert len(text.rstrip('\n')) <= db_helper.MAX_LOG
    record = json.loads(text)
    assert record['verb'] == 'create'
    assert record['site_id'] == SITE and record['outcome'] == 'internal'
    assert record['at'].endswith('Z')
    assert record['detail'] and detail.startswith(record['detail'])
    assert len(record['detail']) < len(detail)


def test_audit_every_line_stays_parseable_across_mixed_detail_lengths(tmp_path, monkeypatch):
    log = tmp_path / 'audit.log'
    monkeypatch.setattr(db_helper, 'AUDIT_LOG', log)
    for size in (0, 1, 511, 512, 513, 2000, 5000):
        db_helper.audit('verify', outcome='internal', site_id=SITE,
                        database=NAME, detail='d' * size)
    lines = log.read_text().splitlines()
    assert len(lines) == 7
    for line in lines:
        assert len(line) <= db_helper.MAX_LOG
        assert json.loads(line)['site_id'] == SITE


def test_audit_rotates_once_at_the_five_mib_cap(tmp_path, monkeypatch):
    log = tmp_path / 'audit.log'
    monkeypatch.setattr(db_helper, 'AUDIT_LOG', log)
    # Shim: a pre-sized file at the real cap, without writing 5 MiB of records.
    with open(log, 'a', encoding='utf-8') as handle:
        handle.truncate(db_helper.AUDIT_MAX_BYTES)
    assert db_helper.AUDIT_MAX_BYTES == 5 * 1024 * 1024

    db_helper.audit('rotate', outcome='ok', site_id=SITE)
    rotated = tmp_path / 'audit.log.1'
    assert rotated.exists()
    assert rotated.stat().st_size == db_helper.AUDIT_MAX_BYTES
    assert log.stat().st_size < 1024
    assert json.loads(log.read_text())['verb'] == 'rotate'

    # Only one generation: the next cap breach replaces `.1` instead of adding
    # `.2`, so the helper needs no external rotation to stay bounded.
    with open(log, 'a', encoding='utf-8') as handle:
        handle.truncate(db_helper.AUDIT_MAX_BYTES)
    db_helper.audit('delete', outcome='ok', site_id=SITE)
    assert sorted(path.name for path in tmp_path.glob('audit.log*')) == [
        'audit.log', 'audit.log.1']
    assert json.loads(rotated.read_text().splitlines()[0])['verb'] == 'rotate'
    assert json.loads(log.read_text())['verb'] == 'delete'


def test_audit_rotation_honours_a_small_shimmed_cap(tmp_path, monkeypatch):
    log = tmp_path / 'audit.log'
    monkeypatch.setattr(db_helper, 'AUDIT_LOG', log)
    monkeypatch.setattr(db_helper, 'AUDIT_MAX_BYTES', 120)
    first = None
    for index in range(3):
        db_helper.audit('probe', outcome='ok', seq=index)
        first = first or log.read_text().splitlines()[0]
    rotated = tmp_path / 'audit.log.1'
    assert rotated.exists()
    assert first in rotated.read_text()
    assert first not in log.read_text()


def test_audit_skips_a_symlinked_log(tmp_path, monkeypatch):
    target = tmp_path / 'target.txt'
    target.write_text('untouched\n')
    link = tmp_path / 'audit.log'
    link.symlink_to(target)
    monkeypatch.setattr(db_helper, 'AUDIT_LOG', link)
    db_helper.audit('list', outcome='ok')
    assert target.read_text() == 'untouched\n'
    assert link.is_symlink()


# --- logrotate: repo file + deploy install --------------------------------

REPO = Path(db_helper.__file__).resolve().parents[2]
LOGROTATE_REPO = REPO / 'ops' / 'cloudpanel-db-helper.logrotate'
DEPLOY_SCRIPT = REPO / 'ops' / 'deploy-control-api.sh'


def test_logrotate_file_documents_the_policy():
    text = LOGROTATE_REPO.read_text()
    assert '/var/log/cloudpanel-db-helper.log {' in text
    for directive in ('weekly', 'rotate 8', 'compress',
                      'create 0640 root adm'):
        assert directive in text
    assert 'postrotate' not in text and 'endscript' not in text


def test_deploy_installs_the_logrotate_file_root_owned_0644():
    text = DEPLOY_SCRIPT.read_text()
    assert ('install -o root -g root -m 644 ops/cloudpanel-db-helper.logrotate'
            ' /etc/logrotate.d/cloudpanel-db-helper') in text


def test_deploy_preflights_credentials_and_runs_idempotent_setup():
    text = DEPLOY_SCRIPT.read_text()
    # 1. credential preflight: exists, mode 0600, owner root, actionable line.
    assert 'DB_CNF=/etc/cloudpanel-control/mariadb-admin.cnf' in text
    assert 'db_credentials_preflight()' in text and '\ndb_credentials_preflight\n' in text
    assert "[[ ! -f $DB_CNF ]]" in text
    assert "stat -c '%a %u' \"$DB_CNF\"" in text and "!= '600 0'" in text
    assert 'Missing $DB_CNF: create it as root (mode 0600, owner root)' in text
    # 2. the deploy never creates or prints the credential file.
    assert '> $DB_CNF' not in text and '>> $DB_CNF' not in text
    assert 'mariadb-admin.cnf' in text.split('db_credentials_preflight()')[0]
    # 3. dump directory exists as root-only 0700.
    assert 'install -d -o root -g root -m 700 /var/lib/cloudpanel-db-dumps' in text
    assert 'chmod 0700 /var/lib/cloudpanel-db-dumps' in text
    # 4. logrotate file and the idempotent schema verb are part of the deploy.
    assert 'ops/cloudpanel-db-helper.logrotate /etc/logrotate.d/cloudpanel-db-helper' in text
    install_helper = text.index(
        'install -o root -g root -m 755 services/control-api/db_helper.py'
        ' /usr/local/sbin/cloudpanel-db-helper')
    init_schema = text.index('/usr/local/sbin/cloudpanel-db-helper init-schema')
    assert install_helper < init_schema


def test_deploy_script_parses_with_bash():
    bash = shutil.which('bash')
    if not bash:
        pytest.skip('bash not installed')
    process = subprocess.run([bash, '-n', str(DEPLOY_SCRIPT)],
                             capture_output=True, timeout=30)
    assert process.returncode == 0, process.stderr.decode()


# --- sudoers: exact per-verb argv, no wildcards ---------------------------

SUDOERS = Path(db_helper.__file__).resolve().parent / 'sudoers'
DB_HELPER_ARGV = (
    'init-schema',
    '^create [0-9a-f-]{36} [a-z][a-z0-9-]{2,30} [a-z][a-z0-9-]{2,30}$',
    '^delete [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$',
    '^list [0-9a-f-]{36}$',
    '^verify [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$',
    '^rotate [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$',
    '^prune-dumps$',
    '^inventory [0-9a-f-]{36}$',
    '^inventory --all$',
    '^stats [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$',
    '^check [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$',
    '^export [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$',
    '^import [0-9a-f-]{36} [a-z][a-z0-9-]{2,30} [0-9a-f]{32}\\.sql(\\.gz)?$',
    '^web-grant [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$',
    '^web-revoke [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$',
    '^remote-sync [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$',
    # Subscription database size limit (max_db_mb, 2026-12-16).
    '^sizes$',
    '^write-lock [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$',
    '^write-unlock [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$',
)


def db_helper_sudoers_entries():
    prefix = 'controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-db-helper '
    return [line.strip()[len(prefix):] for line in SUDOERS.read_text().splitlines()
            if line.strip().startswith(prefix)]


def test_sudoers_db_helper_entries_are_the_exact_anchored_set():
    entries = db_helper_sudoers_entries()
    assert set(entries) == set(DB_HELPER_ARGV)
    assert len(entries) == len(DB_HELPER_ARGV)
    for entry in entries:
        assert '*' not in entry, entry
    for entry in DB_HELPER_ARGV:
        if entry != 'init-schema':
            assert entry.startswith('^') and entry.endswith('$'), entry


def test_sudoers_is_parsed_by_visudo_when_available():
    visudo = shutil.which('visudo')
    if not visudo:
        pytest.skip('visudo not installed')
    process = subprocess.run([visudo, '-cf', str(SUDOERS)],
                             capture_output=True, timeout=30)
    assert process.returncode == 0, process.stderr.decode()


# --- conflicts: soft-deleted rows do not block reuse ----------------------

def conflicts_shim(rows):
    """Emulate the SQL predicate: only live rows can conflict."""
    def fake_psql_json(query, params=()):
        assert "status<>'deleted'" in query
        values = dict(params)
        return [{'name': row['name'], 'username': row['username']} for row in rows
                if row['status'] != 'deleted'
                and (row['name'] == values['name'] or row['username'] == values['username'])]
    return fake_psql_json


def test_deleted_rows_do_not_block_reuse_but_live_rows_do(monkeypatch):
    deleted = {'name': NAME, 'username': USER, 'status': 'deleted'}
    live = {'name': NAME, 'username': USER, 'status': 'ready'}
    monkeypatch.setattr(db_helper, 'psql_json', conflicts_shim([deleted]))
    assert db_helper.conflicts(NAME, USER) == []
    monkeypatch.setattr(db_helper, 'psql_json', conflicts_shim([live]))
    assert db_helper.conflicts(NAME, USER) == [{'name': NAME, 'username': USER}]


def test_conflicts_query_filters_deleted_in_sql(monkeypatch):
    seen = {}

    def capture(query, params=()):
        seen['query'] = query
        return []

    monkeypatch.setattr(db_helper, 'psql_json', capture)
    db_helper.conflicts(NAME, USER)
    assert "status<>'deleted'" in seen['query']


# --- inventory: read-only platform-convention listing ---------------------

INVENTORY_RAW = '\n'.join([
    'db\tdb-11111111-1',
    'db\tdb-11111111-12',
    'db\tdb-22222222-1',
    'db\tlegacy-db',
    'user\tcp-111111-1',
    'user\tcp-222222-1',
    'user\troot',
])


def test_inventory_is_in_the_argv_allowlist():
    assert db_helper.validate_argv(['inventory', SITE]) == ('inventory', [SITE])
    assert db_helper.validate_argv(['inventory', '--all']) == ('inventory', ['--all'])
    for argv in (['inventory'], ['inventory', SITE, SITE], ['inventory', 'php-demo'],
                 ['inventory', '--other'], ['inventory', '--ALL']):
        with pytest.raises(db_helper.InvalidInput):
            db_helper.validate_argv(argv)


def test_inventory_for_one_site_filters_to_its_convention(monkeypatch):
    queries = []

    def fake_mysql(query, timeout=90):
        queries.append(query)
        return INVENTORY_RAW

    monkeypatch.setattr(db_helper, 'mysql', fake_mysql)
    report = db_helper.inventory(SITE)
    assert report == {'status': 'ok',
                      'databases': ['db-11111111-1', 'db-11111111-12'],
                      'users': ['cp-111111-1']}
    assert 'password' not in json.dumps(report).lower()
    assert all(query.lstrip().upper().startswith('SELECT') for query in queries)
    assert 'INFORMATION_SCHEMA' in queries[0].upper()
    for verb in ('INSERT', 'UPDATE', 'DELETE', 'DROP', 'CREATE', 'ALTER'):
        assert verb not in queries[0].upper()


def test_inventory_all_reports_every_convention_name(monkeypatch):
    monkeypatch.setattr(db_helper, 'mysql', lambda query, timeout=90: INVENTORY_RAW)
    assert db_helper.inventory(None) == {
        'status': 'ok',
        'databases': ['db-11111111-1', 'db-11111111-12', 'db-22222222-1'],
        'users': ['cp-111111-1', 'cp-222222-1']}


def test_inventory_verb_prints_one_line_json(monkeypatch, no_root, capsys):
    monkeypatch.setattr(db_helper, 'mysql', lambda query, timeout=90: INVENTORY_RAW)
    assert db_helper.main(['inventory', '--all']) == db_helper.EXIT_OK
    out = capsys.readouterr().out
    assert out.count('\n') == 1
    payload = json.loads(out)
    assert set(payload) == {'status', 'databases', 'users'}
    assert payload['status'] == 'ok'
    assert 'password' not in out.lower()


def test_deleted_row_does_not_block_create_while_live_row_does(monkeypatch):
    deleted = {'name': NAME, 'username': USER, 'status': 'deleted'}
    live = {'name': NAME, 'username': USER, 'status': 'ready'}
    reserved = []
    monkeypatch.setattr(db_helper, 'site_row', lambda sid: {'kind': 'php'})
    monkeypatch.setattr(db_helper, 'active_count', lambda sid: 0)
    monkeypatch.setattr(db_helper, 'plan_quota', lambda sid: None)
    monkeypatch.setattr(db_helper, 'mariadb_exists', lambda n, u: (0, 0, 0))
    monkeypatch.setattr(db_helper, 'set_status', lambda *a, **k: None)
    monkeypatch.setattr(db_helper, 'reserve',
                        lambda sid, n, u: reserved.append((n, u)) or 'row')
    monkeypatch.setattr(db_helper, 'mysql', lambda sql, timeout=90: '')

    monkeypatch.setattr(db_helper, 'psql_json', conflicts_shim([deleted]))
    assert db_helper.create(SITE, NAME, USER, PASSWORD)['status'] == 'ok'
    assert reserved == [(NAME, USER)]

    monkeypatch.setattr(db_helper, 'psql_json', conflicts_shim([live]))
    with pytest.raises(db_helper.Conflict):
        db_helper.create(SITE, NAME, USER, PASSWORD)
    assert reserved == [(NAME, USER)]


def test_stats_check_export_verbs_are_strict():
    import db_helper as h
    site = '0d30fdca-553b-4c75-b666-37bfc1531607'
    for verb in ('stats', 'check', 'export'):
        assert h.validate_argv([verb, site, 'db-0d30fdca-1']) == (verb, [site, 'db-0d30fdca-1'])
        for bad in ([verb, site], [verb, site, '--all'], [verb, 'x', 'db-0d30fdca-1'],
                    [verb, site, 'db-0d30fdca-1', 'extra']):
            try:
                h.validate_argv(bad)
            except h.InvalidInput:
                continue
            raise AssertionError(bad)


def test_parse_check_summarises_and_filters_names():
    import db_helper as h
    text = ('db-aa.wp_posts                                  OK\n'
            'db-aa.wp_options\n'
            'error    : Table is marked as crashed\n'
            'db-aa.bad;name                                  OK\n'
            'other.table                                     OK\n')
    out = h.parse_check('db-aa', text)
    assert out['tables'] == 2 and out['ok'] == 1
    assert out['issues'] == [{'table': 'wp_options', 'detail': 'error    : Table is marked as crashed'}]


def test_sweep_exports_removes_only_old_files(tmp_path, monkeypatch):
    import os
    import db_helper as h
    monkeypatch.setattr(h, 'EXPORT_DIR', tmp_path)
    old, new = tmp_path / ('a' * 32 + '.sql.gz'), tmp_path / ('b' * 32 + '.sql.gz')
    old.write_bytes(b'x'); new.write_bytes(b'y')
    os.utime(old, (1000, 1000))
    assert h.sweep_exports(now=1000 + h.EXPORT_MAX_AGE + 5) == 1
    assert not old.exists() and new.exists()


# --- delete = full removal (decision 2026-11-23): no pre-drop dump ----------

def test_delete_drops_without_taking_a_dump(monkeypatch, tmp_path):
    order = []
    monkeypatch.setattr(db_helper, 'DUMP_DIR', tmp_path / 'dumps')
    monkeypatch.setattr(db_helper, 'database_row',
                        lambda sid, n: {'name': n, 'username': USER, 'status': 'ready'})
    monkeypatch.setattr(db_helper, 'set_status', lambda *a, **k: order.append(('status', a[2])))
    monkeypatch.setattr(db_helper, 'dump_database',
                        lambda n, target: (_ for _ in ()).throw(AssertionError('no dump on delete')))
    monkeypatch.setattr(db_helper, 'mysql', lambda sql: 'DROP' in sql and order.append(('drop', sql)) or '')
    result = db_helper.delete(SITE, NAME)
    assert result['dump'] is None
    assert [o[0] if o[0] == 'drop' else o[1] for o in order] == ['deleting', 'drop', 'deleted']
    sql = [o[1] for o in order if o[0] == 'drop'][0]
    assert 'DROP USER' in sql and 'DROP DATABASE' in sql


def test_delete_drop_failure_marks_failed(monkeypatch, tmp_path):
    states = []
    monkeypatch.setattr(db_helper, 'DUMP_DIR', tmp_path / 'dumps')
    monkeypatch.setattr(db_helper, 'database_row',
                        lambda sid, n: {'name': n, 'username': USER, 'status': 'ready'})
    monkeypatch.setattr(db_helper, 'set_status', lambda *a, **k: states.append(a[2]))
    monkeypatch.setattr(db_helper, 'mysql',
                        lambda sql: (_ for _ in ()).throw(db_helper.InternalError('drop failed')))
    with pytest.raises(db_helper.InternalError):
        db_helper.delete(SITE, NAME)
    assert states == ['deleting', 'failed']


def test_delete_removes_every_old_dump_of_that_database(monkeypatch, no_root, tmp_path):
    dumps = tmp_path / 'dumps'
    dumps.mkdir()
    monkeypatch.setattr(db_helper, 'DUMP_DIR', dumps)
    monkeypatch.setattr(db_helper, 'database_row',
                        lambda sid, n: {'name': n, 'username': USER, 'status': 'ready'})
    monkeypatch.setattr(db_helper, 'set_status', lambda *a, **k: None)
    monkeypatch.setattr(db_helper, 'mysql', lambda sql: '')
    old = make_dump(dumps, 40 * 86400)
    young = make_dump(dumps, 3600)
    other = make_dump(dumps, 3600, name='db-other-1')
    result = db_helper.delete(SITE, NAME)
    assert result['status'] == 'ok' and result['dumps_removed'] == 2
    assert not old.exists() and not young.exists() and other.exists()


def test_import_filter_drops_cross_database_and_definer():
    import db_helper as h
    assert h.filter_dump_line(b'CREATE DATABASE `x`;\n') == b''
    assert h.filter_dump_line(b'/*!40000 CREATE DATABASE IF NOT EXISTS `x` */;\n') == b''
    assert h.filter_dump_line(b'USE `other`;\n') == b''
    out = h.filter_dump_line(b'/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */\n')
    assert b'DEFINER' not in out
    out = h.filter_dump_line(b'CREATE DEFINER=`root`@`%` TRIGGER t BEFORE INSERT ON a FOR EACH ROW SET @x=1;\n')
    assert b'DEFINER' not in out and b'TRIGGER t' in out
    keep = b"INSERT INTO `t` VALUES (1,'USE `x`;');\n"
    assert h.filter_dump_line(keep) == keep
    site = '0d30fdca-553b-4c75-b666-37bfc1531607'
    assert h.validate_argv(['import', site, 'db-0d30fdca-1', 'a' * 32 + '.sql.gz'])[0] == 'import'


def test_import_account_is_deterministic_and_dropped_with_the_database():
    import db_helper as h
    assert h.import_account('cp-0d30fd-1') == 'cp-0d30fd-1i'
    sql = h.drop_sql('db-0d30fdca-1', 'cp-0d30fd-1')
    assert "DROP USER IF EXISTS 'cp-0d30fd-1i'@'localhost';" in sql
    assert "DROP USER IF EXISTS 'cp-0d30fd-1'@'localhost';" in sql


def test_web_account_is_reserved_and_dropped_with_the_database():
    import db_helper as h
    user = h.web_account('db-0d30fdca-1')
    assert user.startswith('kw-') and len(user) == 19 and user == h.web_account('db-0d30fdca-1')
    assert user != h.web_account('db-0d30fdca-2')
    assert "DROP USER IF EXISTS '%s'@'localhost';" % user in h.drop_sql('db-0d30fdca-1', 'cp-0d30fd-1')
    site = '0d30fdca-553b-4c75-b666-37bfc1531607'
    assert h.validate_argv(['web-grant', site, 'db-0d30fdca-1'])[0] == 'web-grant'
    assert h.validate_argv(['web-revoke', site, 'db-0d30fdca-1'])[0] == 'web-revoke'
    with pytest.raises(h.InvalidInput):
        h.validate_argv(['web-grant', site])


def test_web_grant_scopes_one_database_and_caps_connections(monkeypatch):
    import db_helper as h
    seen = []
    monkeypatch.setattr(h, 'database_row', lambda sid, n: {'name': n, 'username': 'cp-0d30fd-1', 'status': 'ready'})
    monkeypatch.setattr(h, 'mysql', lambda sql, timeout=90: seen.append(sql) or '')
    out = h.web_grant('0d30fdca-553b-4c75-b666-37bfc1531607', 'db-0d30fdca-1', 'A' * 20 + 'b1' * 10)
    sql = seen[0]
    user = h.web_account('db-0d30fdca-1')
    assert out['username'] == user
    assert "ON `db-0d30fdca-1`.* TO '%s'@'localhost'" % user in sql
    assert 'MAX_USER_CONNECTIONS 5' in sql and 'ACCOUNT UNLOCK' in sql
    assert 'GRANT OPTION' not in sql and '*.*' not in sql
    monkeypatch.setattr(h, 'database_row', lambda sid, n: {'name': n, 'status': 'rotating'})
    with pytest.raises(h.Conflict):
        h.web_grant('0d30fdca-553b-4c75-b666-37bfc1531607', 'db-0d30fdca-1', 'A' * 20 + 'b1' * 10)


def test_web_revoke_locks_and_kills_sessions(monkeypatch):
    import db_helper as h
    seen = []

    def fake(sql, timeout=90):
        seen.append(sql)
        return '17\n23\n' if 'PROCESSLIST' in sql else ''
    monkeypatch.setattr(h, 'mysql', fake)
    out = h.web_revoke('0d30fdca-553b-4c75-b666-37bfc1531607', 'db-0d30fdca-1')
    assert out['killed'] == 2
    assert 'ACCOUNT LOCK' in seen[0] and 'ALTER USER IF EXISTS' in seen[0]
    assert seen[2:] == ['KILL CONNECTION 17;\n', 'KILL CONNECTION 23;\n']


def test_every_api_called_helper_verb_has_a_sudoers_line():
    """The API reaches the helper only through sudo: a verb without its exact
    sudoers line fails in production while root-run checks still pass."""
    sudoers = (Path(__file__).resolve().parents[1] / 'sudoers').read_text()
    for verb in db_helper.ARITY:
        if verb in ('init-schema', 'rehost'):
            continue  # run as root: by deploy, by cloudpanel-site-type
        assert re.search(r'cloudpanel-db-helper \^?' + re.escape(verb) + r'\b', sudoers), verb


@pytest.mark.parametrize('kind,old,new', [('node', 'localhost', '127.0.0.1'), ('php', '127.0.0.1', 'localhost')])
def test_accounts_follow_the_type_of_the_site(monkeypatch, kind, old, new):
    ran, stored = [], []
    monkeypatch.setattr(db_helper, 'psql', lambda *a: kind)
    monkeypatch.setattr(db_helper, 'psql_json', lambda *a: [
        {'id': '1', 'name': 'shop', 'username': 'shop-u', 'account_host': old},
        {'id': '2', 'name': 'done', 'username': 'done-u', 'account_host': new},
        {'id': '3', 'name': 'half', 'username': 'half-u', 'account_host': old}])
    # `half` was renamed before a crash, only the registry still has the old host.
    monkeypatch.setattr(db_helper, 'mariadb_state', lambda name, user, host: {'users': int((name == 'half') == (host == new))})
    monkeypatch.setattr(db_helper, 'mysql', ran.append)
    monkeypatch.setattr(db_helper, 'set_account_host', lambda site, row, host: stored.append((row, host)))
    assert db_helper.rehost(SITE)['moved'] == ['shop', 'half']
    assert len(ran) == 1 and ran[0].endswith("RENAME USER 'shop-u'@'%s' TO 'shop-u'@'%s';\n" % (old, new))
    assert stored == [('1', new), ('3', new)]


# --- plan limit (max_databases) in the root helper ------------------------

@pytest.mark.parametrize('row,used_on_site,allowed', [
    (None, 2, True), (None, 3, False),                           # no plan limit: 3 per site
    ({'base': None, 'addon': None, 'used': 9}, 2, True),         # snapshot without the key
    ({'base': 10, 'addon': None, 'used': 5}, 5, True),           # the plan allows more than 3
    ({'base': 10, 'addon': None, 'used': 10}, 0, False),         # total over the subscription
    ({'base': 3, 'addon': 2, 'used': 4}, 4, True),               # add-on packages count
    ({'base': 0, 'addon': None, 'used': 0}, 0, False),           # 0 = none allowed
])
def test_create_uses_the_plan_limit_from_the_registry(monkeypatch, row, used_on_site, allowed):
    queries = []
    monkeypatch.setattr(db_helper, 'psql_json',
                        lambda query, params=(): queries.append((query, params)) or row)
    monkeypatch.setattr(db_helper, 'site_row', lambda sid: {'kind': 'php'})
    monkeypatch.setattr(db_helper, 'active_count', lambda sid: used_on_site)
    monkeypatch.setattr(db_helper, 'conflicts', lambda n, u: [])
    monkeypatch.setattr(db_helper, 'mariadb_exists', lambda n, u: (0, 0, 0))
    monkeypatch.setattr(db_helper, 'reserve', lambda sid, n, u: 'row')
    monkeypatch.setattr(db_helper, 'set_status', lambda *a, **k: None)
    monkeypatch.setattr(db_helper, 'mysql', lambda sql, timeout=90: '')
    if allowed:
        assert db_helper.create(SITE, NAME, USER, PASSWORD)['status'] == 'ok'
    else:
        with pytest.raises(db_helper.Conflict, match='quota'):
            db_helper.create(SITE, NAME, USER, PASSWORD)
    assert 'sub.addon_limits' in queries[0][0] and queries[0][1] == (('site_id', SITE),)


# --- grants, dump permissions, admission --------------------------------------

GRANT_NAME, GRANT_USER, GRANT_PASSWORD = 'shop-db', 'shopdbuser', 'Aa1!Bb2@Cc3#Dd4$Ee5%Ff6'


def test_show_databases_scope_is_one_database():
    text = ("GRANT USAGE ON *.* TO `shopdbuser`@`127.0.0.1`\n"
            "GRANT " + ', '.join(p.upper() for p in db_helper.PRIVILEGES) +
            " ON `shop-db`.* TO `shopdbuser`@`127.0.0.1`")
    report = db_helper.grant_report(text, GRANT_NAME, '127.0.0.1')
    assert report['ok'] is True and report['db_grants'] == 1
    assert report['global_grants'] == 0


def test_global_create_grant_outfile_are_not_granted():
    sql = db_helper.create_sql(GRANT_NAME, GRANT_USER, GRANT_PASSWORD, '127.0.0.1').upper()
    assert 'ON *.*' not in sql
    for forbidden in ('FILE', 'PROCESS', 'EXECUTE', 'EVENT', 'GRANT OPTION'):
        assert forbidden not in sql
    # CREATE is present but db-scoped, so CREATE DATABASE stays impossible.
    assert 'GRANT SELECT, INSERT, UPDATE, DELETE, CREATE' in sql


def test_show_grants_is_exactly_one_db_scoped_line():
    text = ("GRANT USAGE ON *.* TO `shopdbuser`@`127.0.0.1`\n"
            "GRANT " + ', '.join(p.upper() for p in db_helper.PRIVILEGES) +
            " ON `shop-db`.* TO `shopdbuser`@`127.0.0.1`")
    report = db_helper.grant_report(text, GRANT_NAME, '127.0.0.1')
    assert report['ok'] is True and report['grant_option'] is False
    assert report['privileges'] == sorted(db_helper.PRIVILEGES)
    assert db_helper.grant_report(text + '\nGRANT SELECT ON *.* TO `shopdbuser`@`127.0.0.1`',
                                  GRANT_NAME, '127.0.0.1')['ok'] is False


def test_dump_after_delete_is_owner_only(monkeypatch):
    class FakeStat:
        st_mode = stat.S_IFREG | 0o644
        st_uid = 0
        st_size = 32

    class FakePath:
        def lstat(self):
            return FakeStat()

        def stat(self):
            return FakeStat()

    modes = []
    monkeypatch.setattr(db_helper.os, 'chmod', lambda path, mode: modes.append(mode))
    db_helper.secure_dump(FakePath())
    assert modes == [0o600]


def test_two_creates_cannot_take_the_last_slot(monkeypatch):
    import threading
    import time
    rows, results = [], []
    monkeypatch.setattr(db_helper, 'site_row', lambda sid: {'kind': 'php', 'state': 'ready'})

    def quota(site_id):
        used = len(rows)
        time.sleep(.05)      # the other create would count here as well
        return used, 1
    monkeypatch.setattr(db_helper, 'plan_quota', quota)
    monkeypatch.setattr(db_helper, 'conflicts', lambda n, u: [])
    monkeypatch.setattr(db_helper, 'mariadb_exists', lambda *a: (0, 0, 0))
    monkeypatch.setattr(db_helper, 'reserve', lambda sid, n, u: rows.append(n) or 'row')
    monkeypatch.setattr(db_helper, 'set_status', lambda *a, **k: None)
    monkeypatch.setattr(db_helper, 'mysql', lambda sql, timeout=90: '')

    def create(name):
        try:
            results.append(db_helper.create(SITE, name, name, GRANT_PASSWORD)['status'])
        except db_helper.Conflict as error:
            results.append(str(error))
    threads = [threading.Thread(target=create, args=(n,)) for n in ('shop-one', 'shop-two')]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == ['Site database quota reached', 'ok'] and len(rows) == 1
