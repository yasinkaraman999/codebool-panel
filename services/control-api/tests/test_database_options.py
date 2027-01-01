"""Control-plane connections disable JIT without dropping DSN options."""
from psycopg.conninfo import conninfo_to_dict

import pytest

import database


def _capture(monkeypatch):
    seen = {}

    def fake_connect(dsn, **kwargs):
        seen['dsn'] = dsn
        seen.update(kwargs)
        return object()
    monkeypatch.setattr(database.psycopg, 'connect', fake_connect)
    return seen


def test_connect_disables_jit(monkeypatch):
    seen = _capture(monkeypatch)
    database.connect('dbname=x_test')
    params = conninfo_to_dict(seen['dsn'])
    assert params['dbname'] == 'x_test' and params['options'] == '-c jit=off'
    assert seen['connect_timeout'] == 5


def test_existing_options_are_kept(monkeypatch):
    # The test fixture isolates each test with -c search_path; replacing it
    # made every test share one schema.
    seen = _capture(monkeypatch)
    database.connect("dbname=x_test options='-c search_path=test_abc,public'")
    assert conninfo_to_dict(seen['dsn'])['options'] == '-c search_path=test_abc,public -c jit=off'


def test_uri_dsn_and_explicit_jit_setting(monkeypatch):
    seen = _capture(monkeypatch)
    database.connect('postgresql://u@127.0.0.1:5432/x_test')
    params = conninfo_to_dict(seen['dsn'])
    assert params['host'] == '127.0.0.1' and params['options'] == '-c jit=off'
    database.connect("dbname=x_test options='-c jit=on'")
    assert conninfo_to_dict(seen['dsn'])['options'] == '-c jit=on'


def test_a_full_server_is_waited_for_and_other_errors_are_not(monkeypatch):
    answers, waits = [], []
    def connect(*args, **kwargs):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(database.psycopg, 'connect', connect)
    monkeypatch.setattr(database.time, 'sleep', waits.append)
    full = database.psycopg.OperationalError('FATAL:  remaining connection slots are reserved for roles with the SUPERUSER attribute')
    answers[:] = [full, full, 'db']
    assert database.connect('dbname=x') == 'db' and len(waits) == 2
    answers[:] = [database.psycopg.OperationalError('password authentication failed'), 'db']
    with pytest.raises(database.psycopg.OperationalError):
        database.connect('dbname=x')
    answers[:] = [full] * 50
    with pytest.raises(database.psycopg.OperationalError):
        database.connect('dbname=x')
    assert len(waits) == 2 + database.FULL_RETRIES
