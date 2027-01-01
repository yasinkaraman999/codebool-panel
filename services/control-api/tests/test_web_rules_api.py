"""Web rules API: scope, validation, hashing, apply and rollback (fake DB + helper)."""
import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from web_rules_api import HASH_RE, install_web_rules  # noqa: E402

D1 = '11111111-1111-4111-8111-111111111111'
D2 = '22222222-2222-4222-8222-222222222222'
D3 = '33333333-3333-4333-8333-333333333333'
USERS = {'root': {'id': 'u-root', 'role': 'superadmin'}, 'r1': {'id': 'u-r1', 'role': 'reseller'},
         'c1': {'id': 'u-c1', 'role': 'customer'}, 'c2': {'id': 'u-c2', 'role': 'customer'}}
DOMAINS = {
    D1: {'id': D1, 'hostname': 'php.demo.test', 'kind': 'primary', 'site_id': 's1', 'status': 'active',
         'dns_mode': 'builtin', 'owner_user_id': 'u-c1', 'reseller_id': 'u-r1', 'owner_reseller': 'u-r1'},
    D2: {'id': D2, 'hostname': 'alias.demo.test', 'kind': 'alias', 'site_id': 's1', 'status': 'active',
         'dns_mode': 'builtin', 'owner_user_id': 'u-c1', 'reseller_id': 'u-r1', 'owner_reseller': 'u-r1'},
    D3: {'id': D3, 'hostname': 'other.demo.test', 'kind': 'primary', 'site_id': 's2', 'status': 'active',
         'dns_mode': 'cloudflare', 'owner_user_id': 'u-c2', 'reseller_id': None, 'owner_reseller': None},
}


class Result:
    def __init__(self, rows):
        self.rows = rows

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


class Store:
    def __init__(self):
        self.rows = {}


class FakeDB:
    def __init__(self, store):
        self.store = store

    def execute(self, sql, params=()):
        if 'JOIN subscriptions' in sql:
            return Result([dict(DOMAINS[params[0]], site_kind='php')] if params[0] in DOMAINS else [])
        if sql.startswith('SELECT hostname FROM domains WHERE parent_domain_id'):
            return Result([{'hostname': 'alias.demo.test'}] if params[0] == D1 else [])
        if sql.startswith('SELECT * FROM domain_web_rules'):
            row = self.store.rows.get(params[0])
            return Result([copy.deepcopy(row)] if row else [])
        if sql.startswith('INSERT INTO domain_web_rules'):
            did, deny, prot, pages, hot, workdir, rewrite, rate, redirects, maintenance, _by, applied, error = params
            old = self.store.rows.get(did, {})
            self.store.rows[did] = {'ip_deny': json.loads(deny), 'protected': json.loads(prot),
                                    'error_pages': json.loads(pages), 'hotlink': json.loads(hot),
                                    'workdir': workdir, 'rewrite': rewrite, 'rate_limit': json.loads(rate),
                                    'redirects': json.loads(redirects), 'maintenance': json.loads(maintenance),
                                    'applied_at': datetime.now(timezone.utc) if applied else old.get('applied_at'),
                                    'last_error': error}
            return Result([])
        if sql.startswith('DELETE FROM domain_web_rules'):
            self.store.rows.pop(params[0], None)
            return Result([])
        raise AssertionError('unexpected SQL: ' + sql[:80])


class Helper:
    def __init__(self):
        self.calls = []
        self.fail = None

    def __call__(self, action, domain):
        self.calls.append((action, domain))
        if self.fail:
            out, self.fail = self.fail, None
            return out
        return {'status': 'ok', 'domain': domain, 'changed': True}


@pytest.fixture
def api():
    store, helper = Store(), Helper()

    class Connect:
        def __enter__(self):
            return FakeDB(store)

        def __exit__(self, *exc):
            return False

    def authenticate(request: Request):
        user = USERS.get(request.headers.get('x-test-user'))
        if not user:
            raise HTTPException(401, 'no')
        return user
    app = FastAPI()
    install_web_rules(app, Connect, authenticate, helper=helper)
    with TestClient(app) as client:
        yield client, store, helper


def h(user):
    return {'x-test-user': user}


BODY = {'ip_deny': ['203.0.113.7', '198.51.100.9/24'],
        'protected': [{'path': '/admin/', 'realm': 'Yönetim', 'users': [{'name': 'ali', 'password': 'gizli-sifre-1'}]}],
        'error_pages': {'404': '<h1>Yok</h1>'}, 'hotlink': {'enabled': True, 'allowed': ['partner.org']}}


def test_customer_edits_own_domain_and_passwords_become_hashes(api):
    client, store, helper = api
    response = client.put('/domains/%s/web-rules' % D1, headers=h('c1'), json=BODY)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['ip_deny'] == ['203.0.113.7', '198.51.100.0/24']
    assert body['protected'] == [{'path': '/admin', 'realm': 'Yönetim', 'users': ['ali']}]
    assert 'gizli' not in response.text and 'hash' not in response.text
    stored = store.rows[D1]
    assert HASH_RE.match(stored['protected'][0]['users'][0]['hash'])
    assert 'gizli-sifre-1' not in json.dumps(stored, default=str)
    assert helper.calls == [('apply', 'php.demo.test')] and stored['applied_at']
    read = client.get('/domains/%s/web-rules' % D1, headers=h('r1')).json()
    assert read['protected'][0]['users'] == ['ali'] and read['hotlink']['allowed'] == ['partner.org']


def test_empty_password_keeps_the_existing_hash_and_new_user_needs_one(api):
    client, store, helper = api
    assert client.put('/domains/%s/web-rules' % D1, headers=h('root'), json=BODY).status_code == 200
    first = store.rows[D1]['protected'][0]['users'][0]['hash']
    keep = copy.deepcopy(BODY)
    keep['protected'][0]['users'] = [{'name': 'ali'}]
    assert client.put('/domains/%s/web-rules' % D1, headers=h('root'), json=keep).status_code == 200
    assert store.rows[D1]['protected'][0]['users'][0]['hash'] == first
    keep['protected'][0]['users'].append({'name': 'veli'})
    assert client.put('/domains/%s/web-rules' % D1, headers=h('root'), json=keep).status_code == 422


def test_scope_alias_and_foreign_domains(api):
    client, store, helper = api
    assert client.get('/domains/%s/web-rules' % D3, headers=h('c1')).status_code == 404
    assert client.put('/domains/%s/web-rules' % D3, headers=h('r1'), json=BODY).status_code == 404
    assert client.get('/domains/%s/web-rules' % D2, headers=h('c1')).status_code == 422
    assert client.get('/domains/%s/web-rules' % D3, headers=h('root')).json()['cloudflare_proxy'] is True
    assert client.get('/domains/not-a-uuid/web-rules', headers=h('root')).status_code == 404


@pytest.mark.parametrize('patch', [
    {'ip_deny': ['0.0.0.0/0']}, {'ip_deny': ['nope']},
    {'protected': [{'path': 'admin', 'users': [{'name': 'a', 'password': 'xxxxxxxx'}]}]},
    {'protected': [{'path': '/a', 'realm': 'x"y', 'users': [{'name': 'a', 'password': 'xxxxxxxx'}]}]},
    {'protected': [{'path': '/a', 'users': [{'name': 'a', 'password': 'short'}]}]},
    {'protected': [{'path': '/a', 'users': [{'name': 'a b', 'password': 'xxxxxxxx'}]}]},
    {'error_pages': {'418': 'x'}}, {'hotlink': {'enabled': True, 'allowed': ['a b']}},
    {'unknown': 1},
])
def test_invalid_input_never_reaches_the_helper(api, patch):
    client, store, helper = api
    body = dict({'ip_deny': [], 'protected': [], 'error_pages': {}}, **patch)
    assert client.put('/domains/%s/web-rules' % D1, headers=h('root'), json=body).status_code == 422
    assert helper.calls == []


def test_helper_failure_restores_the_previous_rules(api):
    client, store, helper = api
    assert client.put('/domains/%s/web-rules' % D1, headers=h('root'), json=BODY).status_code == 200
    before = copy.deepcopy(store.rows[D1])
    helper.fail = {'status': 'error', 'code': 'nginx_rejected', 'message': 'nginx: bad'}
    response = client.put('/domains/%s/web-rules' % D1, headers=h('root'),
                          json={'ip_deny': ['192.0.2.1'], 'protected': [], 'error_pages': {}})
    assert response.status_code == 422 and 'uygulanamadı' in response.json()['detail']
    after = store.rows[D1]
    assert after['ip_deny'] == before['ip_deny'] and after['last_error'] == 'nginx: bad'
    # first-ever save that fails leaves no row behind
    helper.fail = {'status': 'error', 'code': 'vhost_missing', 'message': 'no vhost'}
    assert client.put('/domains/%s/web-rules' % D3, headers=h('root'), json=BODY).status_code == 409
    assert D3 not in store.rows


def test_site_settings_are_kept_when_a_caller_does_not_send_them(api):
    client, store, helper = api
    url = '/domains/%s/web-rules' % D1
    sent = {'workdir': '/public', 'rewrite': 'rewrite ^/a$ /b last;', 'rate_limit': {'rate': 5, 'burst': 10}}
    done = client.put(url, headers=h('c1'), json=sent)
    assert done.status_code == 200, done.text
    assert client.put(url, headers=h('c1'), json={'ip_deny': ['203.0.113.7']}).status_code == 200
    read = client.get(url, headers=h('c1')).json()
    assert (read['workdir'], read['rewrite'], read['rate_limit']) == (
        '/public', 'rewrite ^/a$ /b last;', {'rate': 5, 'burst': 10})
    for bad in ({'workdir': '/../x'}, {'workdir': '/.git'}, {'rewrite': 'proxy_pass http://x;'},
                {'rate_limit': {'rate': -1}}):
        assert client.put(url, headers=h('c1'), json=bad).status_code == 422, bad
    assert store.rows[D1]['workdir'] == '/public'


def test_htaccess_conversion_saves_nothing_and_is_scoped(api):
    client, store, helper = api
    url = '/domains/%s/web-rules/convert' % D1
    out = client.post(url, headers=h('c1'), json={'text': 'RewriteRule ^a$ b.php [L]\nHeader set X y'}).json()
    assert out['rewrite'] == 'rewrite ^/a$ /b.php last;\n' and len(out['notes']) == 1
    assert not store.rows and not helper.calls
    assert client.post(url, headers=h('c2'), json={'text': ''}).status_code == 404


def test_redirects_and_maintenance_leave_the_other_rules_alone(api):
    client, store, helper = api
    base = '/domains/%s/' % D1
    assert client.put(base + 'web-rules', headers=h('c1'), json=BODY).status_code == 200
    one = {'kind': 'page', 'from': 'https://www.php.demo.test/eski/', 'to': '/yeni'}
    done = client.put(base + 'redirects', headers=h('c1'), json={'redirects': [one]})
    assert done.status_code == 200, done.text
    assert done.json()['redirects'] == [{'kind': 'page', 'from': '/eski', 'to': '/yeni', 'code': 301, 'keep': False}]
    assert client.put(base + 'maintenance', headers=h('c1'), json={'enabled': True, 'allow_ips': ['203.0.113.7']}).status_code == 200
    assert client.put(base + 'web-rules', headers=h('c1'), json={'ip_deny': []}).status_code == 200
    seen = client.get(base + 'redirects', headers=h('r1')).json()
    assert seen['redirects'][0]['from'] == '/eski' and seen['maintenance']['enabled'] and seen['aliases'] == ['alias.demo.test']
    for bad in ({'kind': 'page', 'from': '/a', 'to': '/a'}, {'kind': 'site', 'to': 'https://php.demo.test'},
                {'kind': 'site', 'from': 'baska.test', 'to': 'https://x.com'}, {'kind': 'page', 'from': 'https://x.com/a', 'to': '/b'}):
        assert client.put(base + 'redirects', headers=h('c1'), json={'redirects': [bad]}).status_code == 422, bad
    assert client.put(base + 'maintenance', headers=h('c1'), json={'enabled': True, 'allow_ips': ['x']}).status_code == 422
    assert client.get(base + 'redirects', headers=h('c2')).status_code == 404
    helper.fail = {'status': 'error', 'code': 'nginx_rejected', 'message': 'no'}
    assert client.put(base + 'redirects', headers=h('c1'), json={'redirects': []}).status_code == 422
    assert store.rows[D1]['redirects'][0]['to'] == '/yeni'
