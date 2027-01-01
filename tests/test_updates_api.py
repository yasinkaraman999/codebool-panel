"""System updates API: superadmin gate, cache, fresh throttle, refresh rate limit and audit."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'services' / 'control-api'))

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

import updates_api
from updates_api import install_updates

USERS = {
    'admin': {'id': 'u-admin', 'username': 'admin', 'role': 'superadmin'},
    'reseller': {'id': 'u-res', 'username': 'res', 'role': 'reseller'},
    'customer': {'id': 'u-cus', 'username': 'cus', 'role': 'customer'},
}


JOB = '20261212T101500Z-abc123'
HOST = 'cp1.example.test'


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class FakeHelper:
    def __init__(self):
        self.calls = []
        self.refresh_result = {'ok': True, 'duration': 4.2, 'returncode': 0, 'stderr_tail': ''}
        self.fail = False
        self.payloads = []
        self.apply_result = {'ok': True, 'job_id': JOB, 'action': 'os'}
        self.job_result = {'ok': True, 'job': {'id': JOB, 'action': 'os', 'state': 'running', 'steps': []},
                           'log': 'hello', 'running': True, 'reboot_scheduled': None}
        self.reboot_result = {'ok': True, 'seconds': 60, 'scheduled_at': '2026-12-12T10:16:00Z'}

    def __call__(self, verb, timeout, payload=None):
        self.calls.append(verb)
        if payload is not None:
            self.payloads.append((verb, payload))
        if self.fail:
            raise RuntimeError('boom: secret path /root/x')
        if verb == 'apply':
            return dict(self.apply_result)
        if verb == 'job':
            return dict(self.job_result)
        if verb == 'jobs':
            return {'ok': True, 'jobs': [{'id': JOB, 'state': 'ok'}]}
        if verb == 'reboot':
            return dict(self.reboot_result)
        if verb == 'status':
            n = self.calls.count('status')
            return {'generated_at': 'now', 'n': n, 'upgradable': {'total': 3, 'security': 1, 'items': []},
                    'checks': []}
        return dict(self.refresh_result)


@pytest.fixture
def api():
    clock, helper, audits = Clock(), FakeHelper(), []

    def authenticate(request: Request):
        name = request.headers.get('x-user')
        if not name:
            raise HTTPException(401, 'Invalid authentication')
        return USERS[name]

    def superadmin(user):
        if user['role'] != 'superadmin':
            raise HTTPException(403, 'Superadmin required')

    app = FastAPI()
    install_updates(app, connect=lambda: None, authenticate=authenticate, superadmin=superadmin,
                    helper=helper, audit=lambda request, user, event, meta: audits.append((event, user['id'], meta)),
                    clock=clock, hostname=lambda: HOST)
    with TestClient(app) as client:
        yield client, helper, clock, audits


ADMIN = {'x-user': 'admin'}


def test_only_superadmin(api):
    client, helper, _, _ = api
    assert client.get('/system/updates').status_code == 401
    for who in ('reseller', 'customer'):
        assert client.get('/system/updates', headers={'x-user': who}).status_code == 403
        assert client.post('/system/updates/refresh', headers={'x-user': who}).status_code == 403
    assert helper.calls == []


def test_status_is_cached_for_ten_minutes(api):
    client, helper, clock, _ = api
    first = client.get('/system/updates', headers=ADMIN).json()
    assert first['cached'] is False and first['n'] == 1 and first['can_apply'] is True and first['hostname'] == HOST
    clock.now += 599
    second = client.get('/system/updates', headers=ADMIN).json()
    assert second['cached'] is True and second['n'] == 1 and second['cache_age_seconds'] == 599
    clock.now += 2
    third = client.get('/system/updates', headers=ADMIN).json()
    assert third['cached'] is False and third['n'] == 2
    assert helper.calls == ['status', 'status']


def test_fresh_bypasses_cache_but_is_throttled(api):
    client, helper, clock, _ = api
    client.get('/system/updates', headers=ADMIN)
    clock.now += 20
    fresh = client.get('/system/updates?fresh=1', headers=ADMIN).json()
    assert fresh['cached'] is False and fresh['n'] == 2
    clock.now += 3
    again = client.get('/system/updates?fresh=1', headers=ADMIN).json()
    assert again['cached'] is True and again['n'] == 2  # inside the 15 s window
    clock.now += 15
    assert client.get('/system/updates?fresh=1', headers=ADMIN).json()['n'] == 3
    assert client.get('/system/updates?fresh=2', headers=ADMIN).status_code == 422


def test_refresh_runs_helper_then_status_audits_and_rate_limits(api):
    client, helper, clock, audits = api
    response = client.post('/system/updates/refresh', headers=ADMIN)
    assert response.status_code == 200, response.text
    body = response.json()
    assert helper.calls == ['refresh', 'status']
    assert body['refresh']['ok'] is True and body['refresh']['duration'] == 4.2 and body['cached'] is False
    assert [event for event, _, _ in audits] == ['system_updates_refresh_start', 'system_updates_refresh']
    assert audits[-1][1] == 'u-admin' and audits[-1][2]['ok'] is True
    clock.now += 30
    limited = client.post('/system/updates/refresh', headers=ADMIN)
    assert limited.status_code == 429 and int(limited.headers['retry-after']) == 90
    assert helper.calls == ['refresh', 'status']
    clock.now += 91
    assert client.post('/system/updates/refresh', headers=ADMIN).status_code == 200
    # the refreshed status replaced the cache
    assert client.get('/system/updates', headers=ADMIN).json()['cached'] is True


def test_refresh_failure_is_reported_not_hidden(api):
    client, helper, _, audits = api
    helper.refresh_result = {'ok': False, 'duration': 1, 'returncode': 100,
                             'stderr_tail': 'E: boom ' + 'x' * 5000}
    body = client.post('/system/updates/refresh', headers=ADMIN).json()
    assert body['refresh']['ok'] is False and len(body['refresh']['stderr_tail']) == 2048
    assert audits[-1][2]['ok'] is False


def test_helper_fault_is_opaque_503(api):
    client, helper, _, _ = api
    helper.fail = True
    response = client.get('/system/updates', headers=ADMIN)
    assert response.status_code == 503 and 'secret' not in response.text and '/root' not in response.text
    assert client.post('/system/updates/refresh', headers=ADMIN).status_code == 503


def test_invoke_helper_uses_fixed_argv_only(monkeypatch):
    seen = {}

    class Done:
        stdout = b'{"ok": true}'

    def fake_run(argv, **kwargs):
        seen['argv'], seen['kwargs'] = argv, kwargs
        return Done()

    monkeypatch.setattr(updates_api.subprocess, 'run', fake_run)
    assert updates_api.invoke_helper('status', 5) == {'ok': True}
    assert seen['argv'] == ['/usr/bin/sudo', '-n', updates_api.HELPER, 'status']
    assert seen['kwargs'].get('shell') is not True
    with pytest.raises(RuntimeError):
        updates_api.invoke_helper('upgrade', 5)


def test_wiring_in_app_sudoers_and_deploy():
    root = Path(__file__).parents[1]
    assert 'install_updates(app, connect, authenticate, superadmin)' in (
        root / 'services/control-api/app.py').read_text()
    sudoers = (root / 'services/control-api/sudoers').read_text()
    assert '/usr/local/sbin/cloudpanel-updates-helper ^status$' in sudoers
    assert '/usr/local/sbin/cloudpanel-updates-helper ^refresh$' in sudoers
    for verb in ('apply', 'job', 'jobs', 'reboot'):
        assert '/usr/local/sbin/cloudpanel-updates-helper ^' + verb + '$' in sudoers
    lines = [line for line in sudoers.splitlines() if 'cloudpanel-updates-helper' in line and not line.startswith('#')]
    assert len(lines) == 6 and all(line.rstrip().endswith('$') and '*' not in line for line in lines)
    deploy = (root / 'ops/deploy-control-api.sh').read_text()
    assert 'ops/cloudpanel-updates-helper|/usr/local/sbin/cloudpanel-updates-helper' in deploy
    assert 'services/control-api/updates_api.py|/opt/cloudpanel-control/api/updates_api.py' in deploy
    assert 'install -o root -g root -m 755 ops/cloudpanel-updates-helper /usr/local/sbin/cloudpanel-updates-helper' in deploy
    assert 'ops/cloudpanel-update-runner|/usr/local/sbin/cloudpanel-update-runner' in deploy
    assert 'install -o root -g root -m 755 ops/cloudpanel-update-runner /usr/local/sbin/cloudpanel-update-runner' in deploy
    assert 'ops/waf/nginx-signing-keys.asc|/usr/local/lib/cloudpanel/nginx-signing-keys.asc' in deploy
    assert '/var/lib/cloudpanel-updates/jobs /var/log/cloudpanel-updates' in deploy
    assert 'services/control-api/updates_api.py services/control-api/site_preview.py' in deploy


# ------------------------------------------------------- apply / jobs / reboot

def apply_body(**over):
    body = {'action': 'os', 'confirm': HOST}
    body.update(over)
    return body


def test_apply_and_reboot_are_superadmin_only(api):
    client, helper, _, _ = api
    for who in ('reseller', 'customer'):
        h = {'x-user': who}
        assert client.post('/system/updates/apply', json=apply_body(), headers=h).status_code == 403
        assert client.post('/system/updates/reboot', json={'confirm': HOST}, headers=h).status_code == 403
        assert client.get('/system/updates/jobs/latest', headers=h).status_code == 403
        assert client.get('/system/updates/jobs/' + JOB, headers=h).status_code == 403
        assert client.get('/system/updates/jobs', headers=h).status_code == 403
    assert client.post('/system/updates/apply', json=apply_body()).status_code == 401
    assert client.get('/system/updates/jobs/latest').status_code == 401
    assert helper.calls == []


def test_apply_requires_the_hostname_and_a_known_action(api):
    client, helper, _, audits = api
    for confirm in ('', 'wrong.example.test', HOST + 'x', 'CP1.example.test'):
        r = client.post('/system/updates/apply', json=apply_body(confirm=confirm), headers=ADMIN)
        assert r.status_code == 400 and 'sunucu adıyla' in r.json()['detail']
    for action in ('', 'upgrade', 'os; id', 'reboot', 'OS', 'dist-upgrade'):
        assert client.post('/system/updates/apply', json=apply_body(action=action), headers=ADMIN).status_code == 400
    assert client.post('/system/updates/apply', json={'action': 'os'}, headers=ADMIN).status_code == 400
    assert client.post('/system/updates/apply', json={'confirm': HOST}, headers=ADMIN).status_code == 422
    assert helper.calls == [] and audits == []


@pytest.mark.parametrize('action', ['os', 'security', 'cloudpanel'])
def test_apply_starts_the_job_audits_and_passes_only_the_action(api, action):
    client, helper, _, audits = api
    helper.apply_result = {'ok': True, 'job_id': JOB, 'action': action}
    r = client.post('/system/updates/apply', json=apply_body(action=action, confirm='  ' + HOST + ' '), headers=ADMIN)
    assert r.status_code == 200 and r.json() == {'ok': True, 'job_id': JOB, 'action': action}
    assert helper.payloads == [('apply', {'action': action})]
    assert audits == [('system_updates_apply', 'u-admin', {'action': action, 'result': 'started', 'job_id': JOB})]


def test_apply_is_rate_limited_to_one_start_per_minute(api):
    client, helper, clock, _ = api
    assert client.post('/system/updates/apply', json=apply_body(), headers=ADMIN).status_code == 200
    clock.now += 20
    limited = client.post('/system/updates/apply', json=apply_body(action='security'), headers=ADMIN)
    assert limited.status_code == 429 and int(limited.headers['retry-after']) == 40
    assert helper.calls.count('apply') == 1
    clock.now += 41
    assert client.post('/system/updates/apply', json=apply_body(), headers=ADMIN).status_code == 200


def test_apply_while_a_job_runs_is_409_with_the_job_id_and_does_not_burn_the_rate_limit(api):
    client, helper, clock, audits = api
    helper.apply_result = {'ok': False, 'error': 'busy', 'job_id': JOB}
    r = client.post('/system/updates/apply', json=apply_body(), headers=ADMIN)
    assert r.status_code == 409 and JOB in r.json()['detail']
    assert audits[-1][2]['result'] == 'busy' and audits[-1][2]['job_id'] == JOB
    helper.apply_result = {'ok': True, 'job_id': JOB, 'action': 'os'}
    assert client.post('/system/updates/apply', json=apply_body(), headers=ADMIN).status_code == 200


def test_apply_helper_failures_are_opaque(api):
    client, helper, _, audits = api
    helper.apply_result = {'ok': False, 'error': 'spawn_failed', 'detail': 'secret /root/x'}
    r = client.post('/system/updates/apply', json=apply_body(), headers=ADMIN)
    assert r.status_code == 503 and 'secret' not in r.text and audits[-1][2]['result'] == 'error'
    helper.fail = True
    r = client.post('/system/updates/apply', json=apply_body(), headers=ADMIN)
    assert r.status_code == 503 and 'secret' not in r.text and '/root' not in r.text


def test_job_endpoints_validate_the_id_and_relay_the_helper(api):
    client, helper, _, _ = api
    for bad in ('x', '..%2F..%2Fetc', JOB + 'x', JOB.upper(), '20261212T101500Z-abc12', JOB[:-1] + 'g'):
        assert client.get('/system/updates/jobs/' + bad, headers=ADMIN).status_code in (400, 404)
    assert helper.payloads == []
    got = client.get('/system/updates/jobs/' + JOB, headers=ADMIN)
    assert got.status_code == 200 and got.json()['job']['id'] == JOB and got.json()['log'] == 'hello'
    assert got.json()['running'] is True and helper.payloads[-1] == ('job', {'id': JOB})
    latest = client.get('/system/updates/jobs/latest', headers=ADMIN)
    assert latest.status_code == 200 and helper.payloads[-1] == ('job', {})
    assert client.get('/system/updates/jobs', headers=ADMIN).json() == {'jobs': [{'id': JOB, 'state': 'ok'}]}
    helper.job_result = {'ok': False, 'error': 'not_found'}
    assert client.get('/system/updates/jobs/' + JOB, headers=ADMIN).status_code == 404
    helper.fail = True
    r = client.get('/system/updates/jobs/latest', headers=ADMIN)
    assert r.status_code == 503 and 'secret' not in r.text


def test_finished_job_invalidates_the_status_cache_and_is_audited_once(api):
    client, helper, _, audits = api
    client.get('/system/updates', headers=ADMIN)
    assert client.get('/system/updates', headers=ADMIN).json()['cached'] is True
    helper.job_result = {'ok': True, 'running': False, 'log': 'done', 'reboot_scheduled': None,
                         'job': {'id': JOB, 'action': 'os', 'state': 'ok', 'exit_code': 0, 'steps': [], 'summary': {}}}
    client.get('/system/updates/jobs/' + JOB, headers=ADMIN)
    client.get('/system/updates/jobs/latest', headers=ADMIN)
    results = [a for a in audits if a[0] == 'system_updates_apply_result']
    assert len(results) == 1 and results[0][2] == {'job_id': JOB, 'action': 'os', 'result': 'ok', 'exit_code': 0}
    after = client.get('/system/updates', headers=ADMIN).json()
    assert after['cached'] is False and helper.calls.count('status') == 2


def test_result_already_in_the_audit_log_is_not_written_again_after_a_restart():
    audits, asked = [], []

    class Db:
        def __enter__(self): return self
        def __exit__(self, *exc): return False
        def execute(self, sql, params):
            asked.append(params)
            return self
        def fetchone(self): return (1,)

    app = FastAPI()
    helper = FakeHelper()
    helper.job_result = {'ok': True, 'running': False, 'log': '', 'reboot_scheduled': None,
                         'job': {'id': JOB, 'action': 'os', 'state': 'ok', 'exit_code': 0, 'steps': [], 'summary': {}}}
    install_updates(app, connect=Db, authenticate=lambda: {'id': 'u', 'role': 'superadmin'},
                    superadmin=lambda user: None, helper=helper,
                    audit=lambda request, user, event, meta: audits.append(event))
    with TestClient(app) as client:
        assert client.get('/system/updates/jobs/' + JOB).status_code == 200
    assert asked == [(JOB,)] and audits == []


def test_running_job_keeps_the_cache_and_writes_no_result_audit(api):
    client, helper, _, audits = api
    client.get('/system/updates', headers=ADMIN)
    client.get('/system/updates/jobs/' + JOB, headers=ADMIN)
    assert client.get('/system/updates', headers=ADMIN).json()['cached'] is True
    assert [a for a in audits if a[0] == 'system_updates_apply_result'] == []


def test_reboot_needs_the_hostname_but_cancel_does_not(api):
    client, helper, _, audits = api
    for confirm in ('', 'nope'):
        assert client.post('/system/updates/reboot', json={'confirm': confirm}, headers=ADMIN).status_code == 400
    assert helper.calls == []
    r = client.post('/system/updates/reboot', json={'confirm': HOST}, headers=ADMIN)
    assert r.status_code == 200 and r.json() == {'ok': True, 'seconds': 60, 'scheduled_at': '2026-12-12T10:16:00Z'}
    assert helper.payloads[-1] == ('reboot', {'cancel': False})
    assert audits[-1] == ('system_updates_reboot', 'u-admin', {'result': 'ok'})
    c = client.post('/system/updates/reboot', json={'cancel': True}, headers=ADMIN)
    assert c.status_code == 200 and c.json() == {'ok': True, 'cancelled': True}
    assert helper.payloads[-1] == ('reboot', {'cancel': True}) and audits[-1][0] == 'system_updates_reboot_cancel'


def test_reboot_is_409_while_an_update_runs_and_503_on_failure(api):
    client, helper, _, audits = api
    helper.reboot_result = {'ok': False, 'error': 'busy', 'job_id': JOB}
    r = client.post('/system/updates/reboot', json={'confirm': HOST}, headers=ADMIN)
    assert r.status_code == 409 and JOB in r.json()['detail'] and audits[-1][2]['result'] == 'busy'
    helper.reboot_result = {'ok': False, 'error': 'shutdown_failed'}
    assert client.post('/system/updates/reboot', json={'confirm': HOST}, headers=ADMIN).status_code == 503


def test_invoke_helper_sends_the_payload_as_json_stdin(monkeypatch):
    seen = {}

    class Done:
        stdout = b'{"ok": true}'

    def fake_run(argv, **kwargs):
        seen['argv'], seen['input'] = argv, kwargs['input']
        return Done()

    monkeypatch.setattr(updates_api.subprocess, 'run', fake_run)
    updates_api.invoke_helper('apply', 5, {'action': 'security'})
    assert seen['argv'] == ['/usr/bin/sudo', '-n', updates_api.HELPER, 'apply']
    assert json.loads(seen['input']) == {'action': 'security'}
    updates_api.invoke_helper('status', 5)
    assert json.loads(seen['input']) == {}
    for verb in ('install', 'upgrade', 'apply; id', ''):
        with pytest.raises(RuntimeError):
            updates_api.invoke_helper(verb, 5)


def test_default_hostname_is_the_machine_name(monkeypatch):
    monkeypatch.setattr(updates_api.socket, 'gethostname', lambda: 'box.example.test')
    app = FastAPI()

    def authenticate(request: Request):
        return USERS['admin']

    install_updates(app, connect=lambda: None, authenticate=authenticate,
                    superadmin=lambda user: None, helper=FakeHelper())
    with TestClient(app) as client:
        assert client.get('/system/updates').json()['hostname'] == 'box.example.test'


def test_other_pages_get_the_old_answer_while_a_new_one_is_collected(api):
    import time
    client, helper, clock, _ = api
    read = client.app.state.system_updates
    assert read()['n'] == 1
    clock.now += 601
    assert read()['n'] == 1  # old answer, at once
    for _ in range(100):
        if read()['n'] == 2:
            break
        time.sleep(0.01)
    assert read()['n'] == 2 and helper.calls == ['status', 'status']
    # A failing helper keeps the old answer and lets the next caller retry.
    helper.fail = True
    clock.now += 601
    assert read()['n'] == 2
    helper.fail = False
    for _ in range(100):
        if read()['n'] > 2:
            break
        time.sleep(0.01)
    assert read()['n'] > 2
