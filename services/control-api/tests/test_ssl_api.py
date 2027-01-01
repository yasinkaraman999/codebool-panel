"""Domain SSL API contract: RBAC, confirmation, job polling and error mapping.

A fake database exposes only the two SELECTs the module issues, and a fake
helper mirrors the root helper's JSON. No PostgreSQL, sudo or nginx is needed.
"""
import copy
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parents[1]))
from ssl_api import JobRegistry, install_domain_ssl  # noqa: E402

D1 = '11111111-1111-4111-8111-111111111111'
D2 = '22222222-2222-4222-8222-222222222222'
D3 = '33333333-3333-4333-8333-333333333333'
MISSING = '99999999-9999-4999-8999-999999999999'

USERS = {
    'root': {'id': 'u-root', 'role': 'superadmin'},
    'r1': {'id': 'u-r1', 'role': 'reseller'},
    'r2': {'id': 'u-r2', 'role': 'reseller'},
    'c1': {'id': 'u-c1', 'role': 'customer'},
    'c2': {'id': 'u-c2', 'role': 'customer'},
}

DOMAINS = {
    D1: {'id': D1, 'hostname': 'php.demo.test', 'kind': 'primary',
         'parent_domain_id': None, 'site_id': 'site-1', 'status': 'active',
         'ssl_enabled': True, 'owner_user_id': 'u-c1', 'reseller_id': 'u-r1',
         'owner_reseller': 'u-r1', 'parent_hostname': None},
    D2: {'id': D2, 'hostname': 'shop.demo.test', 'kind': 'alias',
         'parent_domain_id': D1, 'site_id': 'site-1', 'status': 'active',
         'ssl_enabled': True, 'owner_user_id': 'u-c1', 'reseller_id': 'u-r1',
         'owner_reseller': 'u-r1', 'parent_hostname': 'php.demo.test'},
    D3: {'id': D3, 'hostname': 'other.demo.test', 'kind': 'primary',
         'parent_domain_id': None, 'site_id': 'site-2', 'status': 'active',
         'ssl_enabled': True, 'owner_user_id': 'u-c2', 'reseller_id': 'u-r2',
         'owner_reseller': 'u-r2', 'parent_hostname': None},
}


class Result:
    def __init__(self, rows):
        self.rows = rows

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return list(self.rows)


class FakeDB:
    def execute(self, sql, params=()):
        if 'JOIN subscriptions' in sql:
            return Result([dict(DOMAINS[params[0]])] if params[0] in DOMAINS else [])
        if 'parent_domain_id=%s' in sql:
            rows = [{'id': key, 'hostname': value['hostname']}
                    for key, value in DOMAINS.items()
                    if value['parent_domain_id'] == params[0]]
            return Result(rows)
        raise AssertionError('unexpected SQL: ' + sql)


class Connect:
    def __enter__(self):
        return FakeDB()

    def __exit__(self, *exc):
        return False


def connect():
    return Connect()


def authenticate(request: Request):
    user = USERS.get(request.headers.get('x-test-user'))
    if not user:
        raise HTTPException(401, 'Invalid authentication')
    return user


def status_payload(hostname='php.demo.test', sans=None, eligible=False):
    return {
        'status': 'ok', 'domain': hostname, 'available': True, 'source': 'local-ca',
        'issuer': 'CN = CloudPanel VM local test CA', 'subject': 'CN = ' + hostname,
        'not_before': '2026-11-20T21:24:34+00:00',
        'not_after': '2027-02-18T21:24:34+00:00', 'days_left': 89,
        'sans': list(sans if sans is not None else [hostname]),
        'key_mode': '0600', 'key_matches': True, 'chain_valid': True,
        'chain_error': None,
        'vhosts': [{'file': hostname + '.conf', 'server_names': [hostname]}],
        'hsts': {'enabled': False, 'max_age': None, 'include_subdomains': False,
                 'preload': False, 'vhosts': 1, 'unmanaged': False},
        'force_https': {'enabled': False, 'vhosts': 1, 'unmanaged': False},
        'letsencrypt': {'eligible': eligible,
                        'reason': None if eligible else 'private_name',
                        'detail': 'Private name' if not eligible else 'Tunnel'},
    }


class FakeHelper:
    def __init__(self):
        self.calls = []
        self.status = status_payload()
        self.override = {}

    def __call__(self, action, payload):
        self.calls.append((action, copy.deepcopy(payload)))
        if action in self.override:
            outcome = self.override.pop(action)
            if isinstance(outcome, Exception):
                raise outcome
            return copy.deepcopy(outcome)
        if action == 'status':
            data = copy.deepcopy(self.status)
            if payload['domain'] == 'php.demo.test':
                return data
            return status_payload(payload['domain'])
        if action == 'hsts':
            enabled = bool(payload.get('enabled'))
            self.status['hsts'] = {'enabled': enabled,
                                   'max_age': payload.get('max_age') if enabled else None,
                                   'include_subdomains': bool(payload.get('include_subdomains')),
                                   'preload': bool(payload.get('preload')),
                                   'vhosts': 1, 'unmanaged': False}
            return {'status': 'ok', 'domain': payload['domain'], 'changed': True,
                    'hsts': dict(self.status['hsts'])}
        if action == 'force-https':
            enabled = bool(payload.get('enabled'))
            self.status['force_https'] = {'enabled': enabled, 'vhosts': 1,
                                          'unmanaged': False}
            return {'status': 'ok', 'domain': payload['domain'], 'changed': True,
                    'force_https': dict(self.status['force_https']),
                    'verification': {'checked': True, 'http_status': 301,
                                     'https_status': 200}}
        if action == 'reissue':
            return {'status': 'ok', 'domain': payload['domain'], 'reissued': True,
                    'source': 'local-ca', 'sans': [payload['domain']]}
        if action == 'letsencrypt':
            return {'status': 'ok', 'domain': payload['domain'],
                    'source': 'letsencrypt', 'sans': [payload['domain']]}
        raise AssertionError('unexpected action ' + action)


class InlineExecutor:
    def submit(self, function, *args):
        return function(*args)


@pytest.fixture
def api():
    helper = FakeHelper()
    app = FastAPI()
    install_domain_ssl(app, connect, authenticate, helper=helper,
                       executor=InlineExecutor(), jobs=JobRegistry())
    with TestClient(app) as client:
        yield client, helper


def headers(user):
    return {'x-test-user': user}


def test_superadmin_reads_any_domain(api):
    client, _ = api
    response = client.get('/domains/%s/ssl' % D3, headers=headers('root'))
    assert response.status_code == 200
    body = response.json()
    assert body['hostname'] == 'other.demo.test' and body['editable'] is True


def test_customer_reads_own_domain_but_cannot_edit(api):
    client, _ = api
    body = client.get('/domains/%s/ssl' % D1, headers=headers('c1')).json()
    assert body['role'] == 'customer' and body['editable'] is False


def test_reseller_reads_own_customer_domain(api):
    client, _ = api
    assert client.get('/domains/%s/ssl' % D1, headers=headers('r1')).status_code == 200
    assert client.get('/domains/%s/ssl' % D3, headers=headers('r1')).status_code == 404


def test_customer_cannot_read_foreign_domain(api):
    client, _ = api
    assert client.get('/domains/%s/ssl' % D3, headers=headers('c1')).status_code == 404


def test_malformed_domain_id_is_404(api):
    client, _ = api
    assert client.get('/domains/not-a-uuid/ssl', headers=headers('root')).status_code == 404


def test_alias_read_reports_target_certificate(api):
    client, helper = api
    body = client.get('/domains/%s/ssl' % D2, headers=headers('c1')).json()
    assert body['alias_of'] == 'php.demo.test'
    assert body['target']['domain_id'] == D1
    assert helper.calls[-1] == ('status', {'domain': 'php.demo.test'})


def test_alias_san_coverage_is_computed(api):
    client, helper = api
    helper.status['sans'] = ['php.demo.test']
    body = client.get('/domains/%s/ssl' % D1, headers=headers('root')).json()
    assert body['aliases'][0]['hostname'] == 'shop.demo.test'
    assert body['aliases'][0]['covered'] is False
    assert body['alias_sans_missing'] == ['shop.demo.test']


def test_customer_cannot_change_hsts(api):
    client, helper = api
    response = client.post('/domains/%s/ssl/hsts' % D1, headers=headers('c1'),
                           json={'enabled': True, 'max_age': 31536000})
    assert response.status_code == 403
    assert not [call for call in helper.calls if call[0] == 'hsts']


def test_reseller_updates_hsts_on_alias_target(api):
    client, helper = api
    response = client.post('/domains/%s/ssl/hsts' % D2, headers=headers('r1'),
                           json={'enabled': True, 'max_age': 31536000,
                                 'include_subdomains': True, 'preload': False})
    assert response.status_code == 200
    call = [item for item in helper.calls if item[0] == 'hsts'][-1]
    assert call[1]['domain'] == 'php.demo.test'
    assert response.json()['hsts']['enabled'] is True


def test_hsts_preload_policy_is_enforced_before_helper(api):
    client, helper = api
    response = client.post('/domains/%s/ssl/hsts' % D1, headers=headers('root'),
                           json={'enabled': True, 'max_age': 3600,
                                 'include_subdomains': True, 'preload': True})
    assert response.status_code == 422
    assert not [call for call in helper.calls if call[0] == 'hsts']


def test_force_https_returns_verification(api):
    client, _ = api
    response = client.post('/domains/%s/ssl/force-https' % D1, headers=headers('root'),
                           json={'enabled': True})
    assert response.status_code == 200
    data = response.json()['force_https']
    assert data['enabled'] is True
    assert data['verification']['http_status'] == 301


def test_force_https_customer_is_forbidden(api):
    client, _ = api
    assert client.post('/domains/%s/ssl/force-https' % D1, headers=headers('c2'),
                       json={'enabled': True}).status_code == 404
    assert client.post('/domains/%s/ssl/force-https' % D1, headers=headers('c1'),
                       json={'enabled': True}).status_code == 403


def test_reissue_requires_the_typed_confirmation(api):
    client, helper = api
    response = client.post('/domains/%s/ssl/reissue' % D1, headers=headers('root'),
                           json={'include_aliases': True, 'confirm': 'wrong.test'})
    assert response.status_code == 422
    assert not [call for call in helper.calls if call[0] == 'reissue']


def test_reissue_queues_a_job_and_poll_reports_success(api):
    client, helper = api
    response = client.post('/domains/%s/ssl/reissue' % D1, headers=headers('root'),
                           json={'include_aliases': True, 'confirm': 'php.demo.test'})
    assert response.status_code == 202
    job = response.json()
    assert job['status'] == 'queued'
    call = [item for item in helper.calls if item[0] == 'reissue'][-1]
    assert call[1]['aliases'] == ['shop.demo.test']
    polled = client.get('/domains/%s/ssl/jobs/%s' % (D1, job['job_id']),
                        headers=headers('root')).json()
    assert polled['done'] is True and polled['status'] == 'succeeded'


def test_reissue_can_exclude_aliases(api):
    client, helper = api
    client.post('/domains/%s/ssl/reissue' % D1, headers=headers('root'),
                json={'include_aliases': False, 'confirm': 'php.demo.test'})
    call = [item for item in helper.calls if item[0] == 'reissue'][-1]
    assert call[1]['include_aliases'] is False and call[1]['aliases'] == []


def test_reissue_customer_is_forbidden(api):
    client, _ = api
    assert client.post('/domains/%s/ssl/reissue' % D1, headers=headers('c1'),
                       json={'include_aliases': True,
                             'confirm': 'php.demo.test'}).status_code == 403


def test_job_poll_is_scoped_to_the_domain(api):
    client, _ = api
    job = client.post('/domains/%s/ssl/reissue' % D1, headers=headers('root'),
                      json={'include_aliases': True,
                            'confirm': 'php.demo.test'}).json()
    assert client.get('/domains/%s/ssl/jobs/%s' % (D3, job['job_id']),
                      headers=headers('root')).status_code == 404
    assert client.get('/domains/%s/ssl/jobs/not-a-uuid' % D1,
                      headers=headers('root')).status_code == 404


def test_letsencrypt_refusal_is_synchronous_422(api):
    client, helper = api
    response = client.post('/domains/%s/ssl/letsencrypt' % D1, headers=headers('root'),
                           json={'email': 'ops@example.com',
                                 'confirm': 'php.demo.test'})
    assert response.status_code == 422
    assert 'Private name' in response.json()['detail']
    assert not [call for call in helper.calls if call[0] == 'letsencrypt']


def test_letsencrypt_eligible_domain_queues_job(api):
    client, helper = api
    helper.status['letsencrypt'] = {'eligible': True, 'reason': 'tunnel',
                                    'detail': 'Tunnel CNAME'}
    response = client.post('/domains/%s/ssl/letsencrypt' % D1, headers=headers('root'),
                           json={'email': 'ops@example.com',
                                 'confirm': 'php.demo.test'})
    assert response.status_code == 202
    job_id = response.json()['job_id']
    polled = client.get('/domains/%s/ssl/jobs/%s' % (D1, job_id),
                        headers=headers('root')).json()
    assert polled['status'] == 'succeeded'


def test_helper_busy_maps_to_409(api):
    client, helper = api
    helper.override['hsts'] = {'status': 'error', 'code': 'busy',
                               'message': 'Another TLS operation is running'}
    response = client.post('/domains/%s/ssl/hsts' % D1, headers=headers('root'),
                           json={'enabled': False})
    assert response.status_code == 409


def test_helper_infrastructure_failure_maps_to_502(api):
    client, helper = api
    helper.override['hsts'] = {'status': 'error', 'code': 'nginx_test_failed',
                               'message': 'nginx -t rejected the change'}
    assert client.post('/domains/%s/ssl/hsts' % D1, headers=headers('root'),
                       json={'enabled': False}).status_code == 502


def test_helper_crash_maps_to_503(api):
    client, helper = api
    helper.override['status'] = RuntimeError('boom')
    response = client.get('/domains/%s/ssl' % D1, headers=headers('root'))
    assert response.status_code == 503


def test_status_helper_error_keeps_read_endpoint_alive(api):
    client, helper = api
    helper.override['status'] = {'status': 'error', 'code': 'cert_unreadable',
                                 'message': 'Certificate operation failed'}
    response = client.get('/domains/%s/ssl' % D1, headers=headers('root'))
    assert response.status_code == 200
    body = response.json()
    assert body['available'] is False
    assert body['error'] == 'cert_unreadable'


def test_response_never_contains_key_material(api):
    client, _ = api
    body = client.get('/domains/%s/ssl' % D1, headers=headers('root')).text
    assert 'PRIVATE KEY' not in body
    assert 'php.demo.test.key' not in body
