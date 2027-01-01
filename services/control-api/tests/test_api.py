from pathlib import Path
from database import connect
import threading
import time

import pytest
from fastapi.testclient import TestClient
from app import create_app

AUTH = {'Authorization': 'Bearer ' + 't' * 48}


@pytest.fixture
def context(tmp_path, pg_dsn):
    token = tmp_path / 'token'
    token.write_text('t' * 48)
    calls = []
    def runner(action, quota=None):
        calls.append((action, quota))
        return {'operation': action, 'status': 'completed'}
    app = create_app(token, tmp_path / 'state', runner, dsn=pg_dsn, legacy_enabled=True)
    with TestClient(app, client=('127.0.0.1',50000)) as client:
        yield client, calls, token, pg_dsn


def await_job(client, identifier):
    for _ in range(100):
        result = client.get('/jobs/' + identifier, headers=AUTH).json()
        if result['status'] in ('succeeded', 'failed'):
            return result
        time.sleep(.01)
    pytest.fail('Job did not finish')


def test_auth_and_health(context):
    client, calls, _, _ = context
    assert client.get('/health').json()['status'] == 'ok'
    for headers in [{}, {'Authorization': 'Bearer incorrect'}, {'Authorization': 'Basic ignored'}]:
        assert client.get('/sites', headers=headers).status_code == 401
        assert client.post('/jobs', headers=headers, json={'operation': 'restart-node'}).status_code == 401
    assert calls == []
    assert client.get('/sites', headers=AUTH).status_code == 200


@pytest.mark.parametrize('body', [
    {'operation': 'sh -c id'}, {'operation': '../deploy'},
    {'operation': 'restart-node', 'domain': 'evil.test'},
    {'operation': 'deploy', 'path': '/tmp/payload'},
    {'operation': 'set-node-quota', 'quota': '1g'},
    {'operation': 'set-node-quota'},
    {'operation': 'deploy', 'quota': 'micro'},
])
def test_reject_unbounded_inputs(context, body):
    client, calls, _, _ = context
    assert client.post('/jobs', headers=AUTH, json=body).status_code == 422
    assert calls == []


@pytest.mark.parametrize('operation,quota', [('reconcile', None), ('deploy', None), ('restart-node', None), ('set-node-quota', 'micro'), ('set-node-quota', 'small')])
def test_fixed_jobs_persist(context, operation, quota):
    client, calls, _, state = context
    body = {'operation': operation}
    if quota:
        body['quota'] = quota
    response = client.post('/jobs', headers=AUTH, json=body)
    assert response.status_code == 202
    result = await_job(client, response.json()['id'])
    assert result['status'] == 'succeeded'
    assert calls == [(operation, quota)]
    with connect(state) as db:
        assert db.execute('SELECT status FROM jobs').fetchone()['status'] == 'succeeded'
    assert client.get('/jobs/not-a-uuid', headers=AUTH).status_code == 422


def test_durable_failure_hides_cli_output(tmp_path, pg_dsn):
    token = tmp_path / 'token'
    token.write_text('t' * 48)
    def failing(*args):
        raise RuntimeError('SECRET FROM THIRD PARTY CLI')
    with TestClient(create_app(token, runner=failing, dsn=pg_dsn, legacy_enabled=True), client=('127.0.0.1',50000)) as client:
        response = client.post('/jobs', headers=AUTH, json={'operation': 'deploy'})
        job = await_job(client, response.json()['id'])
        assert job['status'] == 'failed'
        assert 'SECRET' not in str(job)


def test_queue_limit_and_serial_execution(tmp_path, pg_dsn):
    token = tmp_path / 'token'
    token.write_text('t' * 48)
    gate = threading.Event()
    active = []
    def waiting(*args):
        active.append(1)
        gate.wait(3)
        active.pop()
        return {'ok': True}
    with TestClient(create_app(token, runner=waiting, dsn=pg_dsn, legacy_enabled=True), client=('127.0.0.1',50000)) as client:
        try:
            for _ in range(4):
                assert client.post('/jobs', headers=AUTH, json={'operation': 'deploy'}).status_code == 202
            assert client.post('/jobs', headers=AUTH, json={'operation': 'deploy'}).status_code == 429
            assert len(active) <= 1
        finally:
            gate.set()


def test_interrupted_jobs_fail_on_restart(context):
    client, _, token, state = context
    with connect(state) as db:
        db.execute("INSERT INTO jobs (id,operation,status) VALUES ('old','deploy','running')")
    with TestClient(create_app(token, runner=lambda *a: {}, dsn=state, legacy_enabled=True), client=('127.0.0.1',50000)):
        with connect(state) as db:
            assert db.execute("SELECT status FROM jobs WHERE id='old'").fetchone()['status'] == 'failed'
