"""Subscription/domain API: RBAC, limits, runtime seams, alias helper, lifecycle."""
import time
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import create_app
from database import connect
from identity import PASSWORDS
import subscription_api
from subscription_api import enforce_resource_limit

PW = 'CorrectHorseBatteryStaple'


class FakeAlias:
    def __init__(self, fail=False, status='ok', code=None):
        self.calls = []
        self.fail = fail
        self.status = status
        self.code = code

    def __call__(self, action, payload):
        if self.fail:
            raise OSError('helper not installed')
        self.calls.append((action, dict(payload)))
        if self.status == 'failed':
            return {'status': 'failed', 'code': self.code, 'message': 'alias failed'}
        return {'status': 'ok'}

    def actions(self):
        return [action for action, _ in self.calls]


class FakeDestroyer:
    def __init__(self):
        self.calls = []
        self.fail = None

    def __call__(self, action, site_id, name=None):
        self.calls.append((action, site_id, name))
        if self.fail == action:
            from fastapi import HTTPException
            raise HTTPException(502, 'Site kaldırılamadı (%s: test)' % action)
        return {'status': 'ok'}


def build(pg_dsn, alias=None, **extra):
    provisioner = extra.pop('provisioner', lambda sid: {'status': 'ready'})
    return create_app(dsn=pg_dsn, runner=lambda *a: {'ok': True},
                      provisioner=provisioner,
                      alias_helper=alias or FakeAlias(), **extra)


@pytest.fixture
def subs(pg_dsn):
    alias = FakeAlias()
    app = build(pg_dsn, alias)
    app.state.site_destroyer = FakeDestroyer()
    with TestClient(app) as client:
        encoded = PASSWORDS.hash(PW)
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                       "('u-root','root',%s,'superadmin')", (encoded,))
            db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                       "('u-r1','r1',%s,'reseller'),('u-r2','r2',%s,'reseller')",
                       (encoded, encoded))
            db.execute("INSERT INTO reseller_quotas VALUES"
                       "('u-r1',10,10,4096,4000),('u-r2',10,10,4096,4000)")
            db.execute("INSERT INTO users(id,username,password_hash,role,reseller_id) VALUES"
                       "('u-c1','c1',%s,'customer','u-r1'),"
                       "('u-c2','c2',%s,'customer','u-r2')", (encoded, encoded))

        def login(name):
            response = client.post('/auth/login', json={'username': name, 'password': PW})
            assert response.status_code == 200, response.text
            return {'Authorization': 'Bearer ' + response.json()['access_token']}

        headers = {name: login(name) for name in ('root', 'r1', 'r2', 'c1', 'c2')}
        yield client, headers, pg_dsn, alias


def create_sub(client, headers, hostname='one.example.test', plan='micro',
               owner='u-c1', **extra):
    response = client.post('/subscriptions', headers=headers, json={
        'hostname': hostname, 'plan_key': plan, 'owner_user_id': owner, **extra})
    assert response.status_code == 201, response.text
    return response.json()


def create_domain(client, headers, sub_id, hostname, kind='addon', **extra):
    return client.post('/subscriptions/' + sub_id + '/domains', headers=headers,
                       json={'hostname': hostname, 'kind': kind, **extra})


def small_sub(client, headers, hostname='small.example.test', **extra):
    return create_sub(client, headers, hostname=hostname, plan='small', **extra)


def settle(client, headers):
    # A finished provision queues follow-up jobs (local network, quota) a moment
    # later, so "idle" has to hold on two consecutive looks to be believed.
    idle = 0
    for _ in range(600):
        rows = client.get('/jobs', headers=headers).json()['jobs']
        if not any(row['status'] in ('queued', 'running', 'pending', 'provisioning')
                   for row in rows):
            idle += 1
            if idle >= 3:
                return
        else:
            idle = 0
        time.sleep(.02)
    raise AssertionError('jobs did not settle')


# ------------------------------------------------------------------- access
def test_requires_authentication(subs):
    client, _, _, _ = subs
    for path in ('/service-plans', '/subscriptions', '/domains', '/ui/menu', '/ui/counts'):
        assert client.get(path).status_code == 401


def test_customer_cannot_create_subscription(subs):
    client, headers, _, _ = subs
    response = client.post('/subscriptions', headers=headers['c1'], json={
        'hostname': 'denied.example.test', 'plan_key': 'micro',
        'owner_user_id': 'u-c1'})
    assert response.status_code == 403


def test_reseller_cannot_create_for_foreign_customer(subs):
    client, headers, _, _ = subs
    response = client.post('/subscriptions', headers=headers['r1'], json={
        'hostname': 'foreign.example.test', 'plan_key': 'micro',
        'owner_user_id': 'u-c2'})
    assert response.status_code == 404


def test_reseller_creates_for_own_customer(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['r1'], hostname='r1.example.test')
    assert body['owner_user_id'] == 'u-c1'
    assert body['reseller_id'] == 'u-r1'


def test_reseller_list_is_scoped(subs):
    client, headers, _, _ = subs
    create_sub(client, headers['root'], 'a.example.test')
    create_sub(client, headers['root'], 'b.example.test', owner='u-c2')
    listed = client.get('/subscriptions', headers=headers['r1']).json()
    assert [row['owner_user_id'] for row in listed['subscriptions']] == ['u-c1']
    assert listed['total'] == 1


def test_customer_list_and_detail_are_scoped(subs):
    client, headers, _, _ = subs
    first = create_sub(client, headers['root'], 'a.example.test')
    create_sub(client, headers['root'], 'b.example.test', owner='u-c2')
    listed = client.get('/subscriptions', headers=headers['c1']).json()
    assert listed['total'] == 1
    assert client.get('/subscriptions/' + first['id'],
                      headers=headers['c1']).status_code == 200
    other = client.get('/subscriptions?owner=u-c2', headers=headers['root']).json()
    assert client.get('/subscriptions/' + other['subscriptions'][0]['id'],
                      headers=headers['c1']).status_code == 404


def test_customer_mutations_are_forbidden(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    for method, path, payload in (
            ('patch', '/subscriptions/' + body['id'], {'status': 'suspended'}),
            ('post', '/subscriptions/' + body['id'] + '/suspend', {}),
            ('post', '/subscriptions/' + body['id'] + '/sync-plan', {}),
            ('delete', '/subscriptions/' + body['id'] + '?confirm=one.example.test', None),
            ('post', '/subscriptions/' + body['id'] + '/domains',
             {'hostname': 'x.example.test', 'kind': 'alias',
              'parent_id': body['primary_domain_id']})):
        call = getattr(client, method)
        response = call(path, headers=headers['c1'], json=payload) \
            if payload is not None else call(path, headers=headers['c1'])
        assert response.status_code == 403, (path, response.text)


def test_reseller_cannot_suspend_or_change_plan(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['r1'])
    assert client.post('/subscriptions/' + body['id'] + '/suspend',
                       headers=headers['r1']).status_code == 403
    assert client.patch('/subscriptions/' + body['id'], headers=headers['r1'],
                        json={'plan_key': 'small'}).status_code == 403


def test_customer_cannot_add_domain(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    assert create_domain(client, headers['c1'], body['id'], 'alias.example.test',
                         'alias', parent_id=body['primary_domain_id']).status_code == 403


def test_reseller_cannot_touch_foreign_subscription(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'], owner='u-c2')
    assert client.get('/subscriptions/' + body['id'],
                      headers=headers['r1']).status_code == 404
    assert create_domain(client, headers['r1'], body['id'], 'x.example.test',
                         'alias', parent_id=body['primary_domain_id']).status_code == 404


def test_domain_detail_scope(subs):
    client, headers, _, _ = subs
    first = create_sub(client, headers['root'], 'a.example.test')
    second = create_sub(client, headers['root'], 'b.example.test', owner='u-c2')
    assert client.get('/domains/' + first['primary_domain_id'],
                      headers=headers['c1']).status_code == 200
    assert client.get('/domains/' + second['primary_domain_id'],
                      headers=headers['c1']).status_code == 404


# -------------------------------------------------------------------- plans
def test_plan_catalog(subs):
    client, headers, _, _ = subs
    plans = client.get('/service-plans', headers=headers['c1']).json()['plans']
    assert {'micro', 'small'} <= {plan['key'] for plan in plans}


def test_plan_create_with_explicit_key(subs):
    client, headers, _, _ = subs
    limits = {'max_sites': 2, 'max_domains': 8, 'max_addon': 2,
              'max_subdomains': 2, 'max_aliases': 3, 'max_disk_mb': 1024,
              'max_mailboxes': 20, 'max_databases': 4}
    response = client.post('/service-plans', headers=headers['root'], json={
        'key': 'starter', 'name': 'Starter', 'limits': limits})
    assert response.status_code == 201, response.text
    assert client.get('/service-plans', headers=headers['root']).json()['plans'][-1]['key'] == 'starter'


def test_plan_create_requires_superadmin(subs):
    client, headers, _, _ = subs
    response = client.post('/service-plans', headers=headers['r1'], json={
        'name': 'Nope', 'limits': {}})
    assert response.status_code == 403


def test_plan_duplicate_conflict(subs):
    client, headers, _, _ = subs
    limits = client.get('/service-plans', headers=headers['root']).json()['plans'][1]['limits']
    response = client.post('/service-plans', headers=headers['root'], json={
        'key': 'micro', 'name': 'Duplicate', 'limits': limits})
    assert response.status_code == 409


@pytest.mark.parametrize('limits', [
    {'max_sites': 1},
    {'max_sites': -1, 'max_domains': 2, 'max_addon': 0, 'max_subdomains': 0,
     'max_aliases': 0, 'max_disk_mb': 1, 'max_mailboxes': 1, 'max_databases': 1},
    {'max_sites': 1, 'max_domains': 1, 'max_addon': 1, 'max_subdomains': 1,
     'max_aliases': 1, 'max_disk_mb': 1, 'max_mailboxes': 1, 'max_databases': 1},
    {'max_sites': 1, 'max_domains': 5, 'max_addon': 1, 'max_subdomains': 1,
     'max_aliases': 1, 'max_disk_mb': 1, 'max_mailboxes': 1, 'max_databases': 1,
     'hosting_kinds': ['standard', 'bogus']},
])
def test_plan_limit_validation(subs, limits):
    client, headers, _, _ = subs
    assert client.post('/service-plans', headers=headers['root'], json={
        'name': 'Invalid', 'limits': limits}).status_code == 422


def test_plan_patch_moves_default_and_keeps_snapshots(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    limits = client.get('/service-plans', headers=headers['root']).json()['plans']
    small = next(plan for plan in limits if plan['key'] == 'small')
    changed = dict(small['limits'])
    changed['max_sites'] = 9
    response = client.patch('/service-plans/small', headers=headers['root'], json={
        'name': 'Small v2', 'limits': changed, 'is_default': True})
    assert response.status_code == 200
    plans = {plan['key']: plan for plan in
             client.get('/service-plans', headers=headers['root']).json()['plans']}
    assert plans['small']['is_default'] is True
    assert plans['micro']['is_default'] is False
    detail = client.get('/subscriptions/' + body['id'], headers=headers['root']).json()
    assert detail['limits']['max_sites'] == 1


def test_plan_patch_unknown_key(subs):
    client, headers, _, _ = subs
    assert client.patch('/service-plans/nope', headers=headers['root'],
                        json={'name': 'Nope'}).status_code == 404


# ------------------------------------------------------------- subscription
def test_create_standard_subscription_and_primary(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    assert body['status'] == 'active' and body['hosting_kind'] == 'standard'
    assert body['site_id'] and body['job_id']
    with connect(dsn) as db:
        site = db.execute('SELECT * FROM sites WHERE id=%s', (body['site_id'],)).fetchone()
        domain = db.execute('SELECT * FROM domains WHERE id=%s',
                            (body['primary_domain_id'],)).fetchone()
    assert site['domain'] == 'one.example.test'
    assert str(site['subscription_id']) == body['id']
    assert domain['kind'] == 'primary' and domain['site_id'] == body['site_id']
    assert domain['docroot'].endswith('/htdocs/one.example.test')


def test_create_duplicate_hostname_conflict(subs):
    client, headers, _, _ = subs
    create_sub(client, headers['root'])
    response = client.post('/subscriptions', headers=headers['root'], json={
        'hostname': 'one.example.test', 'plan_key': 'micro', 'owner_user_id': 'u-c1'})
    assert response.status_code == 409


@pytest.mark.parametrize('hostname', ['bad host', '-bad.example.test',
                                      'one.example', '192.0.2.1'])
def test_create_invalid_hostname(subs, hostname):
    client, headers, _, _ = subs
    response = client.post('/subscriptions', headers=headers['root'], json={
        'hostname': hostname, 'plan_key': 'micro', 'owner_user_id': 'u-c1'})
    assert response.status_code == 422


def test_create_unknown_plan(subs):
    client, headers, _, _ = subs
    response = client.post('/subscriptions', headers=headers['root'], json={
        'hostname': 'one.example.test', 'plan_key': 'nope', 'owner_user_id': 'u-c1'})
    assert response.status_code == 422


def test_create_unknown_owner(subs):
    client, headers, _, _ = subs
    response = client.post('/subscriptions', headers=headers['root'], json={
        'hostname': 'one.example.test', 'plan_key': 'micro', 'owner_user_id': 'missing'})
    assert response.status_code == 404


def test_create_rejects_reseller_mismatch(subs):
    client, headers, _, _ = subs
    response = client.post('/subscriptions', headers=headers['root'], json={
        'hostname': 'one.example.test', 'plan_key': 'micro', 'owner_user_id': 'u-c1',
        'reseller_id': 'u-r2'})
    assert response.status_code == 422


@pytest.fixture
def versions(monkeypatch, tmp_path):
    for name in ('v26.15.1', 'v24.24.0'):
        (tmp_path / name).mkdir()
    monkeypatch.setattr(subscription_api, 'NODE_VERSIONS', str(tmp_path))
    monkeypatch.setattr(subscription_api, 'python_versions', lambda: ['3.14'])
    monkeypatch.setattr(subscription_api.dotnet_rules, 'installed', lambda: {'10.0': []})
    monkeypatch.setattr(subscription_api.php_version_api, 'installed_versions', lambda: ['8.1', '8.3', '8.4'])


@pytest.mark.parametrize('extra', [
    {'version': '7.4'}, {'version': '8.3; x'}, {'runtime': 'node', 'version': '18'},
    {'runtime': 'python', 'version': '3.12'}, {'runtime': 'dotnet', 'version': '10.0'}, {'runtime': 'ruby'},
    {'runtime': 'node', 'hosting_kind': 'mail_only'}])
def test_create_rejects_an_impossible_type_or_version(subs, versions, extra):
    client, headers, dsn, _ = subs
    assert client.post('/subscriptions', headers=headers['root'], json={
        'hostname': 'one.example.test', 'plan_key': 'micro',
        'owner_user_id': 'u-c1', **extra}).status_code == 422
    with connect(dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM sites WHERE domain='one.example.test'").fetchone()['n'] == 0


@pytest.mark.parametrize('runtime,version', [('php', '8.4'), ('node', '24'), ('python', None), ('dotnet', None)])
def test_primary_domain_takes_any_site_type(subs, versions, runtime, version):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'], 'typed.example.test', runtime=runtime,
                      **({'version': version} if version else {}))
    with connect(dsn) as db:
        site = db.execute('SELECT s.*,p.php_version,d.docroot FROM sites s JOIN domains d ON d.site_id=s.id'
                          ' LEFT JOIN site_php_settings p ON p.site_id=s.id WHERE s.id=%s', (body['site_id'],)).fetchone()
    assert site['kind'] == runtime
    assert site['docroot'].endswith('/htdocs/typed.example.test')
    assert (site['php_version'] if runtime == 'php' else site['runtime_version']) == version


def test_site_types_say_why_a_type_is_closed(subs, versions):
    client, headers, dsn, _ = subs
    root = headers['root']
    first = {item['value']: item for item in client.get('/site-types?plan_key=micro', headers=root).json()['types']}
    assert list(first) == ['php', 'node', 'python', 'dotnet'] and all(item['allowed'] for item in first.values())
    assert first['php']['versions'] == ['8.4', '8.3', '8.1'] and first['node']['default'] == '26'
    body = create_sub(client, root, 'limited.example.test')
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=limits || '{\"max_apps\": 0}' WHERE id=%s", (body['id'],))
    types = {item['value']: item for item in
             client.get('/site-types?subscription_id=' + body['id'], headers=root).json()['types']}
    assert types['php']['allowed'] and not types['node']['allowed'] and 'hakkı yok' in types['node']['reason']
    assert client.get('/site-types?plan_key=nope', headers=root).status_code == 404


def test_mail_only_subscription_has_no_runtime(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'], 'mailbox.example.test',
                      hosting_kind='mail_only')
    assert body['site_id'] is None
    with connect(dsn) as db:
        domain = db.execute('SELECT * FROM domains WHERE id=%s',
                            (body['primary_domain_id'],)).fetchone()
    assert domain['site_id'] is None and domain['docroot'] is None
    assert domain['mail_enabled'] is True and domain['ssl_enabled'] is False
    assert body['usage']['sites'] == 0 and body['usage']['domains'] == 1


def test_dns_only_subscription_has_no_runtime(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'], 'dnszone.example.test',
                      hosting_kind='dns_only')
    with connect(dsn) as db:
        domain = db.execute('SELECT * FROM domains WHERE id=%s',
                            (body['primary_domain_id'],)).fetchone()
    assert body['site_id'] is None
    assert domain['dns_enabled'] is True and domain['mail_enabled'] is False


def test_hosting_kind_must_be_allowed_by_plan(subs):
    client, headers, _, _ = subs
    micro = next(plan for plan in client.get('/service-plans', headers=headers['root'])
                 .json()['plans'] if plan['key'] == 'micro')
    limits = dict(micro['limits'])
    limits['hosting_kinds'] = ['standard']
    assert client.post('/service-plans', headers=headers['root'], json={
        'key': 'web-only', 'name': 'Web only', 'limits': limits}).status_code == 201
    response = client.post('/subscriptions', headers=headers['root'], json={
        'hostname': 'mail.example.test', 'plan_key': 'web-only',
        'owner_user_id': 'u-c1', 'hosting_kind': 'mail_only'})
    assert response.status_code == 422


def test_list_filters_status_owner_and_query(subs):
    client, headers, _, _ = subs
    create_sub(client, headers['root'], 'one.example.test')
    create_sub(client, headers['root'], 'two.example.test', owner='u-c2')
    assert client.get('/subscriptions?status=suspended',
                      headers=headers['root']).json()['total'] == 0
    assert client.get('/subscriptions?owner=u-c2',
                      headers=headers['root']).json()['total'] == 1
    assert client.get('/subscriptions?q=two',
                      headers=headers['root']).json()['total'] == 1
    page = client.get('/subscriptions?page=2&page_size=1',
                      headers=headers['root']).json()
    assert page['page'] == 2 and page['pages'] == 4


def test_list_rejects_unknown_status(subs):
    client, headers, _, _ = subs
    assert client.get('/subscriptions?status=bogus',
                      headers=headers['root']).status_code == 422


# ------------------------------------------------------------------- limits
def test_runtime_limit_counts_addon(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    response = create_domain(client, headers['root'], body['id'], 'addon.example.test')
    assert response.status_code == 422
    assert 'Plan sınırı' in response.json()['detail'] and 'max_addon' in response.json()['detail']


def test_alias_does_not_consume_runtime_slot(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    assert create_domain(client, headers['root'], body['id'],
                         'addon.example.test').status_code == 201
    response = create_domain(client, headers['root'], body['id'], 'alias.example.test',
                             'alias', parent_id=body['primary_domain_id'])
    assert response.status_code == 201, response.text
    detail = client.get('/subscriptions/' + body['id'], headers=headers['root']).json()
    assert detail['usage']['sites'] == 2
    assert detail['usage']['aliases'] == 1


def test_alias_limit(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    for index in range(5):
        assert create_domain(client, headers['root'], body['id'],
                             'a%d.example.test' % index, 'alias',
                             parent_id=body['primary_domain_id']).status_code == 201
    response = create_domain(client, headers['root'], body['id'], 'a9.example.test',
                             'alias', parent_id=body['primary_domain_id'])
    assert response.status_code == 422
    assert 'max_aliases' in response.json()['detail']


def test_domain_limit_counts_every_kind(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    assert create_domain(client, headers['root'], body['id'], 'addon.example.test').status_code == 201
    for index in range(3):
        assert create_domain(client, headers['root'], body['id'],
                             'alias%d.example.test' % index, 'alias',
                             parent_id=body['primary_domain_id']).status_code == 201
    with connect(subs[2]) as db:
        db.execute("UPDATE subscriptions SET limits = jsonb_set(limits,'{max_domains}','4')"
                   " WHERE id=%s", (body['id'],))
    response = create_domain(client, headers['root'], body['id'], 'x.example.test',
                             'alias', parent_id=body['primary_domain_id'])
    assert response.status_code == 422
    assert 'max_domains' in response.json()['detail']


def test_disk_limit_blocks_new_domain(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    with connect(dsn) as db:
        db.execute("UPDATE site_storage SET bytes=%s WHERE site_id=%s",
                   (600 * 1024 * 1024, body['site_id']))
    response = create_domain(client, headers['root'], body['id'], 'x.example.test',
                             'alias', parent_id=body['primary_domain_id'])
    assert response.status_code == 422
    assert 'disk' in response.json()['detail']


# ------------------------------------------------------------------ domains
def test_addon_creates_runtime_and_domain(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    response = create_domain(client, headers['root'], body['id'], 'shop.example.test')
    assert response.status_code == 201, response.text
    domain = response.json()
    assert domain['kind'] == 'addon' and domain['site_id']
    with connect(dsn) as db:
        site = db.execute('SELECT * FROM sites WHERE id=%s', (domain['site_id'],)).fetchone()
    assert site['domain'] == 'shop.example.test'
    assert str(site['subscription_id']) == body['id']


def test_node_addon_creates_a_site_without_releases(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    response = create_domain(client, headers['root'], body['id'], 'node.example.test',
                             runtime='node')
    assert response.status_code == 201, response.text
    domain = response.json()
    assert domain['kind'] == 'addon'
    assert domain['runtime'] == 'node'
    assert domain['state'] == 'pending'
    assert domain['site_id'] and domain['job_id']
    assert domain['usage']['sites'] == 2 and domain['usage']['addon'] == 1
    with connect(dsn) as db:
        site = db.execute('SELECT * FROM sites WHERE id=%s',
                          (domain['site_id'],)).fetchone()
        row = db.execute('SELECT * FROM domains WHERE id=%s',
                         (domain['id'],)).fetchone()
    assert site['kind'] == 'node' and site['runtime'] == 'node'
    assert str(site['subscription_id']) == body['id']
    assert site['domain'] == 'node.example.test'
    assert (site['ram_mb'], site['cpu_millis'], site['profile']) == (256, 500, 'small')
    assert row['kind'] == 'addon' and row['docroot'].endswith('/htdocs/node.example.test')
    assert str(row['site_id']) == domain['site_id']
    assert row['status'] == 'pending'


@pytest.mark.parametrize('runtime', ['python', 'dotnet'])
def test_addon_may_be_an_application(subs, runtime):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'], 'multi.example.test', plan='small')
    response = create_domain(client, headers['root'], body['id'],
                             runtime + '.example.test', runtime=runtime)
    assert response.status_code == 201, response.text
    domain = response.json()
    assert domain['runtime'] == runtime
    assert domain['state'] == 'pending'
    with connect(dsn) as db:
        site = db.execute('SELECT kind,active_release FROM sites WHERE id=%s',
                          (domain['site_id'],)).fetchone()
    assert site['kind'] == runtime and site['active_release'] is None


def test_php_addon_keeps_docroot_and_pending_state(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    domain = create_domain(client, headers['root'], body['id'],
                           'php.example.test').json()
    assert domain['runtime'] == 'php'
    assert domain['state'] == 'pending'
    assert domain['docroot'].endswith('/htdocs/php.example.test')
    with connect(dsn) as db:
        site = db.execute('SELECT kind FROM sites WHERE id=%s',
                          (domain['site_id'],)).fetchone()
    assert site['kind'] == 'php'


def test_container_subdomain_creates_its_own_runtime(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    response = create_domain(client, headers['root'], body['id'],
                             'api.small.example.test', 'subdomain',
                             parent_id=body['primary_domain_id'], runtime='python')
    assert response.status_code == 201, response.text
    domain = response.json()
    assert domain['kind'] == 'subdomain' and domain['runtime'] == 'python'
    with connect(dsn) as db:
        site = db.execute('SELECT kind FROM sites WHERE id=%s',
                          (domain['site_id'],)).fetchone()
    assert site['kind'] == 'python'


def test_alias_rejects_container_runtime(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    response = create_domain(client, headers['root'], body['id'],
                             'alias.example.test', 'alias',
                             parent_id=body['primary_domain_id'], runtime='node')
    assert response.status_code == 422
    assert 'does not create a runtime' in response.json()['detail']


def test_alias_on_container_addon_shares_runtime_and_creates_nothing(subs):
    client, headers, dsn, alias = subs
    body = small_sub(client, headers['root'])
    addon = create_domain(client, headers['root'], body['id'],
                          'app.example.test', runtime='node').json()
    response = create_domain(client, headers['root'], body['id'],
                             'alias.example.test', 'alias', parent_id=addon['id'])
    assert response.status_code == 201, response.text
    assert response.json()['site_id'] is None
    assert alias.calls[-1] == ('add', {
        'action': 'add', 'hostname': 'alias.example.test',
        'target_domain': 'app.example.test'})
    with connect(dsn) as db:
        row = db.execute('SELECT * FROM domains WHERE hostname=%s',
                         ('alias.example.test',)).fetchone()
        sites = db.execute('SELECT count(*)::int AS n FROM sites'
                           ' WHERE subscription_id=%s', (body['id'],)).fetchone()['n']
    assert row['docroot'] is None and row['ssl_enabled'] is False
    assert str(row['site_id']) == addon['site_id']
    assert sites == 2


def test_capacity_full_returns_422_capacity_runtime(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    with connect(dsn) as db:
        db.execute('UPDATE sites SET ram_mb=512,cpu_millis=1000 WHERE id=%s',
                   (body['site_id'],))
    response = create_domain(client, headers['root'], body['id'],
                             'node.example.test', runtime='node')
    assert response.status_code == 422, response.text
    detail = response.json()['detail']
    assert detail['code'] == 'capacity_runtime'
    assert '512' in detail['message'] and '1000' in detail['message']
    assert detail['used']['ram_mb'] == 512
    assert detail['requested']['ram_mb'] == 256


def test_capacity_boundary_allows_then_rejects(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    first = create_domain(client, headers['root'], body['id'],
                          'one.example.test', runtime='node')
    assert first.status_code == 201, first.text
    with connect(dsn) as db:
        used = db.execute('SELECT coalesce(sum(ram_mb),0)::int AS ram,'
                          ' coalesce(sum(cpu_millis),0)::int AS cpu'
                          ' FROM sites WHERE kind IS NOT NULL').fetchone()
    assert (used['ram'], used['cpu']) == (512, 1000)
    second = create_domain(client, headers['root'], body['id'],
                           'two.example.test', runtime='python')
    assert second.status_code == 422
    assert second.json()['detail']['code'] == 'capacity_runtime'


def test_alias_skips_capacity_admission(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    with connect(dsn) as db:
        db.execute('UPDATE sites SET ram_mb=512,cpu_millis=1000 WHERE id=%s',
                   (body['site_id'],))
    response = create_domain(client, headers['root'], body['id'],
                             'free.example.test', 'alias',
                             parent_id=body['primary_domain_id'])
    assert response.status_code == 201, response.text


def test_container_addon_respects_max_addon(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=jsonb_set(limits,'{max_addon}','0')"
                   ' WHERE id=%s', (body['id'],))
    response = create_domain(client, headers['root'], body['id'],
                             'node.example.test', runtime='node')
    assert response.status_code == 422
    assert 'max_addon' in response.json()['detail']


def test_container_addon_respects_max_sites(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=jsonb_set(limits,'{max_sites}','1')"
                   ' WHERE id=%s', (body['id'],))
    response = create_domain(client, headers['root'], body['id'],
                             'node.example.test', runtime='node')
    assert response.status_code == 422
    assert 'max_sites' in response.json()['detail']


def test_container_addon_respects_max_domains(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=jsonb_set(limits,'{max_domains}','1')"
                   ' WHERE id=%s', (body['id'],))
    response = create_domain(client, headers['root'], body['id'],
                             'node.example.test', runtime='node')
    assert response.status_code == 422
    assert 'max_domains' in response.json()['detail']


def test_disk_limit_blocks_container_addon(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    with connect(dsn) as db:
        db.execute('UPDATE site_storage SET bytes=%s WHERE site_id=%s',
                   (3000 * 1024 * 1024, body['site_id']))
    response = create_domain(client, headers['root'], body['id'],
                             'node.example.test', runtime='node')
    assert response.status_code == 422
    assert 'disk' in response.json()['detail']


def test_container_addon_rejects_nested_and_custom_docroot(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    assert create_domain(client, headers['root'], body['id'],
                         'deep.small.example.test', runtime='node').status_code == 422
    assert create_domain(client, headers['root'], body['id'],
                         'node.example.test', runtime='node',
                         docroot='/srv/custom').status_code == 422


def test_container_addon_duplicate_hostname_conflict(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    assert create_domain(client, headers['root'], body['id'],
                         'node.example.test', runtime='node').status_code == 201
    response = create_domain(client, headers['root'], body['id'],
                             'node.example.test', runtime='python')
    assert response.status_code == 409


def test_container_addon_rbac_and_subscription_state(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    assert create_domain(client, headers['c1'], body['id'],
                         'node.example.test', runtime='node').status_code == 403
    foreign = create_sub(client, headers['root'], 'foreign.example.test',
                         owner='u-c2', hosting_kind='mail_only')
    assert create_domain(client, headers['r1'], foreign['id'],
                         'node.example.test', runtime='node').status_code == 404
    mine = create_domain(client, headers['r1'], body['id'],
                         'mine.example.test', runtime='node')
    assert mine.status_code == 201, mine.text
    assert client.post('/subscriptions/' + body['id'] + '/suspend',
                       headers=headers['root']).status_code == 200
    assert create_domain(client, headers['root'], body['id'],
                         'suspended.example.test', runtime='node').status_code == 409


def test_container_addon_requires_standard_hosting(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'], 'post.example.test',
                      hosting_kind='mail_only')
    response = create_domain(client, headers['root'], body['id'],
                             'node.example.test', runtime='node')
    assert response.status_code == 422
    assert 'hosting kind' in response.json()['detail']


def test_container_addon_rejects_unknown_runtime(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    response = create_domain(client, headers['root'], body['id'],
                             'node.example.test', runtime='ruby')
    assert response.status_code == 422


def test_container_addon_failure_rolls_back_no_orphan_site(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    with connect(dsn) as db:
        db.execute('CREATE FUNCTION reject_domain() RETURNS trigger LANGUAGE plpgsql'
                   " AS $$ BEGIN RAISE EXCEPTION 'forced domain failure'; END $$")
        db.execute('CREATE TRIGGER reject_domain_insert BEFORE INSERT ON domains'
                   ' FOR EACH ROW EXECUTE FUNCTION reject_domain()')
    try:
        with pytest.raises(Exception):
            create_domain(client, headers['root'], body['id'],
                          'node.example.test', runtime='node')
    finally:
        with connect(dsn) as db:
            db.execute('DROP TRIGGER IF EXISTS reject_domain_insert ON domains')
            db.execute('DROP FUNCTION IF EXISTS reject_domain()')
    with connect(dsn) as db:
        sites = db.execute('SELECT count(*)::int AS n FROM sites'
                           ' WHERE subscription_id=%s', (body['id'],)).fetchone()['n']
        domains = db.execute('SELECT count(*)::int AS n FROM domains'
                             ' WHERE subscription_id=%s AND status<>\'deleted\'',
                             (body['id'],)).fetchone()['n']
        orphan = db.execute("SELECT id FROM sites WHERE domain='node.example.test'"
                           ).fetchone()
    assert sites == 1 and domains == 1 and orphan is None


def test_provisioner_health_failure_does_not_fail_container_addon_creation(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    settle(client, headers['root'])  # no provisioner thread racing the second app
    broken = build(dsn, provisioner=lambda sid: (_ for _ in ()).throw(
        RuntimeError('Unexpected health response')))
    with TestClient(broken) as second:
        response = second.post('/subscriptions/' + body['id'] + '/domains',
                               headers=headers['root'],
                               json={'hostname': 'py.example.test',
                                     'kind': 'addon', 'runtime': 'python'})
        assert response.status_code == 201, response.text
        assert response.json()['state'] == 'pending'
    with connect(dsn) as db:
        row = db.execute("SELECT status FROM domains WHERE hostname=%s",
                         ('py.example.test',)).fetchone()
    assert row is not None and row['status'] in ('pending', 'failed', 'active')


def test_container_addon_is_promotable(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    addon = create_domain(client, headers['root'], body['id'],
                          'node.example.test', runtime='node').json()
    settle(client, headers['root'])
    promoted = client.post('/domains/' + addon['id'] + '/promote',
                           headers=headers['root'])
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()['kind'] == 'primary'
    detail = client.get('/domains/' + addon['id'], headers=headers['root']).json()
    assert detail['runtime'] == 'node'


def test_delete_container_addon_destroys_runtime(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    addon = create_domain(client, headers['root'], body['id'],
                          'node.example.test', runtime='node').json()
    settle(client, headers['root'])
    deleted = client.delete('/domains/' + addon['id']
                            + '?confirm=node.example.test', headers=headers['root'])
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()['runtime'] == 'destroyed'
    assert ('destroy-site', addon['site_id'], None) in client.app.state.site_destroyer.calls
    with connect(dsn) as db:
        site = db.execute('SELECT 1 FROM sites WHERE id=%s', (addon['site_id'],)).fetchone()
    assert site is None


def test_delete_domain_failure_keeps_domain_and_marks_site(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    domain = create_domain(client, headers['root'], body['id'], 'fail.example.test').json()
    client.app.state.site_destroyer.fail = 'destroy-site'
    settle(client, headers['root'])
    response = client.delete('/domains/' + domain['id'] + '?confirm=fail.example.test',
                             headers=headers['root'])
    assert response.status_code == 502
    with connect(dsn) as db:
        site = db.execute('SELECT state FROM sites WHERE id=%s', (domain['site_id'],)).fetchone()
        row = db.execute('SELECT status FROM domains WHERE id=%s', (domain['id'],)).fetchone()
    assert site['state'] == 'failed' and row['status'] != 'deleted'
    client.app.state.site_destroyer.fail = None
    settle(client, headers['root'])
    retry = client.delete('/domains/' + domain['id'] + '?confirm=fail.example.test',
                          headers=headers['root'])
    assert retry.status_code == 200, retry.text




def test_subdomain_requires_parent(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    assert create_domain(client, headers['root'], body['id'], 'sub.example.test',
                         'subdomain').status_code == 422


def test_subdomain_parent_must_match_suffix_and_subscription(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    foreign = create_sub(client, headers['root'], 'other.example.test', owner='u-c2')
    assert create_domain(client, headers['root'], body['id'], 'sub.other.example.test',
                         'subdomain', parent_id=foreign['primary_domain_id']).status_code == 404
    assert create_domain(client, headers['root'], body['id'], 'sub.other.example.test',
                         'subdomain', parent_id=body['primary_domain_id']).status_code == 422


def test_nested_subdomain_depth_rejected(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    assert create_domain(client, headers['root'], body['id'], 'deep.sub.small.example.test',
                         'subdomain', parent_id=body['primary_domain_id']).status_code == 422


def test_nested_addon_zone_rejected(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    assert create_domain(client, headers['root'], body['id'],
                         'deep.small.example.test').status_code == 422


def test_custom_docroot_rejected(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    assert create_domain(client, headers['root'], body['id'], 'shop.example.test',
                         docroot='/srv/custom').status_code == 422


def test_alias_requires_runtime_target(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    missing = create_domain(client, headers['root'], body['id'], 'x.example.test',
                            'alias')
    assert missing.status_code == 422
    alias = create_domain(client, headers['root'], body['id'], 'x.example.test', 'alias',
                          parent_id=body['primary_domain_id']).json()
    chained = create_domain(client, headers['root'], body['id'], 'y.example.test', 'alias',
                            parent_id=alias['id'])
    assert chained.status_code == 422


def test_alias_calls_helper_and_shares_runtime(subs):
    client, headers, dsn, alias = subs
    body = create_sub(client, headers['root'])
    response = create_domain(client, headers['root'], body['id'], 'www2.example.test',
                             'alias', parent_id=body['primary_domain_id'])
    assert response.status_code == 201, response.text
    assert alias.calls[-1] == ('add', {
        'action': 'add', 'hostname': 'www2.example.test',
        'target_domain': 'one.example.test'})
    with connect(dsn) as db:
        row = db.execute('SELECT * FROM domains WHERE id=%s',
                         (response.json()['id'],)).fetchone()
    assert row['site_id'] == body['site_id']
    assert row['ssl_enabled'] is False and row['docroot'] is None


def test_alias_helper_absent_returns_503_and_writes_nothing(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    settle(client, headers['root'])  # no provisioner thread racing the second app
    broken = FakeAlias(fail=True)
    with TestClient(build(dsn, broken)) as second:
        response = second.post('/subscriptions/' + body['id'] + '/domains',
                               headers=headers['root'], json={
                                   'hostname': 'alias.example.test', 'kind': 'alias',
                                   'parent_id': body['primary_domain_id']})
        assert response.status_code == 503
        assert 'not installed' in response.json()['detail']
    with connect(dsn) as db:
        assert db.execute("SELECT count(*)::int AS n FROM domains WHERE kind='alias'"
                          ).fetchone()['n'] == 0


def test_alias_helper_conflict_maps_409(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    settle(client, headers['root'])  # no provisioner thread racing the second app
    with TestClient(build(dsn, FakeAlias(status='failed', code='taken'))) as second:
        response = second.post('/subscriptions/' + body['id'] + '/domains',
                               headers=headers['root'], json={
                                   'hostname': 'alias.example.test', 'kind': 'alias',
                                   'parent_id': body['primary_domain_id']})
        assert response.status_code == 409


def test_hostname_conflict_with_site_returns_409(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    response = create_domain(client, headers['root'], body['id'], 'small.example.test')
    assert response.status_code == 409


def test_domain_list_and_detail(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    listed = client.get('/subscriptions/' + body['id'] + '/domains',
                        headers=headers['c1']).json()
    assert listed['total'] == 1 and listed['domains'][0]['kind'] == 'primary'
    detail = client.get('/domains/' + body['primary_domain_id'],
                        headers=headers['c1']).json()
    assert detail['site']['domain'] == 'one.example.test'
    assert detail['subscription']['id'] == body['id']


def test_domains_list_is_role_scoped_and_joined(subs):
    client, headers, _, _ = subs
    one = create_sub(client, headers['root'], 'one.example.test')
    create_sub(client, headers['root'], 'two.example.test', owner='u-c2')
    root = client.get('/domains', headers=headers['root'])
    assert root.status_code == 200
    data = root.json()
    assert data['total'] >= 4 and len(data['domains']) == data['total']
    row = next(item for item in data['domains']
               if item['subscription_id'] == one['id'])
    assert row['subscription_name'] == 'one.example.test'
    assert row['primary_hostname'] == 'one.example.test'
    assert row['plan']['name'] == 'Micro' and row['plan']['limits']['max_sites'] == 1
    assert row['subscription']['primary_hostname'] == 'one.example.test'
    assert row['subscription']['plan_key'] == 'micro'
    assert row['subscription']['limits']['max_sites'] == 1
    assert row['owner_username'] == 'c1'
    assert row['site']['domain'] == 'one.example.test'
    assert row['runtime'] == 'php'
    own = client.get('/domains', headers=headers['c1']).json()
    assert {item['subscription_id'] for item in own['domains']} == {one['id']}
    reseller = client.get('/domains', headers=headers['r1']).json()
    assert {item['subscription_id'] for item in reseller['domains']} == {one['id']}
    foreign = client.get('/domains', headers=headers['c2']).json()
    assert one['id'] not in {item['subscription_id'] for item in foreign['domains']}


def test_domains_list_filters_and_pagination(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    create_domain(client, headers['root'], body['id'], 'alias.example.test',
                  'alias', parent_id=body['primary_domain_id'])
    by_kind = client.get('/domains?kind=alias', headers=headers['root']).json()
    assert [item['hostname'] for item in by_kind['domains']] == ['alias.example.test']
    by_query = client.get('/domains?q=alias.example', headers=headers['root']).json()
    assert by_query['total'] == 1
    by_sub = client.get('/domains?subscription_id=' + body['id'],
                        headers=headers['root']).json()
    assert by_sub['total'] == 2
    assert {item['kind'] for item in by_sub['domains']} == {'primary', 'alias'}
    first = client.get('/domains?page=1&page_size=2', headers=headers['root']).json()
    second = client.get('/domains?page=2&page_size=2', headers=headers['root']).json()
    assert first['page'] == 1 and first['page_size'] == 2
    assert first['pages'] >= 2 and second['page'] == 2
    assert not ({item['id'] for item in first['domains']}
                & {item['id'] for item in second['domains']})
    assert client.get('/domains?kind=bogus',
                      headers=headers['root']).status_code == 422
    empty = client.get('/domains?subscription_id=not-a-uuid',
                       headers=headers['root'])
    assert empty.status_code == 200 and empty.json()['domains'] == []


def test_hostname_can_be_reused_after_delete(subs):
    client, headers, dsn, _ = subs
    first = create_sub(client, headers['root'], 'reuse.example.test',
                       hosting_kind='mail_only')
    settle(client, headers['root'])
    assert client.delete('/subscriptions/' + first['id']
                         + '?confirm=reuse.example.test',
                         headers=headers['root']).status_code == 200
    second = create_sub(client, headers['root'], 'reuse.example.test',
                        hosting_kind='mail_only')
    assert second['primary_hostname'] == 'reuse.example.test'
    with connect(dsn) as db:
        rows = db.execute('SELECT status FROM domains WHERE hostname=%s'
                          ' ORDER BY created_at', ('reuse.example.test',)).fetchall()
    assert [row['status'] for row in rows] == ['deleted', 'active']


def test_alias_hostname_can_be_reused_and_live_duplicate_still_conflicts(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    alias = create_domain(client, headers['root'], body['id'],
                          'alias.example.test', 'alias',
                          parent_id=body['primary_domain_id']).json()
    assert create_domain(client, headers['root'], body['id'],
                         'alias.example.test', 'alias',
                         parent_id=body['primary_domain_id']).status_code == 409
    settle(client, headers['root'])
    assert client.delete('/domains/' + alias['id']
                         + '?confirm=alias.example.test',
                         headers=headers['root']).status_code == 200
    again = create_domain(client, headers['root'], body['id'],
                          'alias.example.test', 'alias',
                          parent_id=body['primary_domain_id'])
    assert again.status_code == 201, again.text
    with connect(dsn) as db:
        rows = db.execute('SELECT id,status FROM domains WHERE hostname=%s'
                          ' ORDER BY created_at', ('alias.example.test',)).fetchall()
    assert {str(row['id']): row['status'] for row in rows}[alias['id']] == 'deleted'
    assert len(rows) == 2


def test_domain_detail_exposes_subscription_fields(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    detail = client.get('/domains/' + body['primary_domain_id'],
                        headers=headers['c1']).json()
    assert detail['subscription_name'] == 'one.example.test'
    assert detail['primary_hostname'] == 'one.example.test'
    assert detail['plan']['key'] == 'micro'
    assert detail['owner_username'] == 'c1'
    assert detail['plan_key'] == 'micro'
    assert detail['plan_name'] == 'Micro'
    assert detail['limits']['max_sites'] == 1
    assert detail['runtime'] == 'php'


# ---------------------------------------------------------------- lifecycle
def test_delete_primary_is_forbidden(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    settle(client, headers['root'])
    assert client.delete('/domains/' + body['primary_domain_id']
                         + '?confirm=one.example.test', headers=headers['root']
                         ).status_code == 409


def test_delete_domain_wrong_confirm(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    domain = create_domain(client, headers['root'], body['id'],
                           'shop.example.test').json()
    settle(client, headers['root'])
    assert client.delete('/domains/' + domain['id'] + '?confirm=wrong',
                         headers=headers['root']).status_code == 422


def test_delete_alias_calls_helper_and_updates_usage(subs):
    client, headers, dsn, alias = subs
    body = create_sub(client, headers['root'])
    alias_row = create_domain(client, headers['root'], body['id'],
                              'alias.example.test', 'alias',
                              parent_id=body['primary_domain_id']).json()
    settle(client, headers['root'])
    response = client.delete('/domains/' + alias_row['id']
                             + '?confirm=alias.example.test', headers=headers['root'])
    assert response.status_code == 200
    assert alias.actions()[-1] == 'remove'
    assert client.get('/subscriptions/' + body['id'],
                      headers=headers['root']).json()['usage']['aliases'] == 0


def test_delete_runtime_domain_destroys_site(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    domain = create_domain(client, headers['root'], body['id'],
                           'shop.example.test').json()
    settle(client, headers['root'])
    response = client.delete('/domains/' + domain['id']
                             + '?confirm=shop.example.test', headers=headers['root'])
    assert response.status_code == 200
    assert response.json()['runtime'] == 'destroyed'
    with connect(dsn) as db:
        site = db.execute('SELECT 1 FROM sites WHERE id=%s',
                          (domain['site_id'],)).fetchone()
        row = db.execute('SELECT status FROM domains WHERE id=%s',
                         (domain['id'],)).fetchone()
    assert site is None
    assert row['status'] == 'deleted'


def test_suspend_and_resume(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    suspended = client.post('/subscriptions/' + body['id'] + '/suspend',
                            headers=headers['root'])
    assert suspended.status_code == 200 and suspended.json()['status'] == 'suspended'
    with connect(dsn) as db:
        statuses = db.execute('SELECT status FROM domains WHERE subscription_id=%s',
                              (body['id'],)).fetchall()
    assert {row['status'] for row in statuses} == {'suspended'}
    assert client.post('/subscriptions/' + body['id'] + '/suspend',
                       headers=headers['root']).status_code == 409
    resumed = client.post('/subscriptions/' + body['id'] + '/resume',
                          headers=headers['root'])
    assert resumed.status_code == 200 and resumed.json()['status'] == 'active'
    assert client.post('/subscriptions/' + body['id'] + '/resume',
                       headers=headers['root']).status_code == 409


def test_domain_create_while_suspended_conflicts(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    client.post('/subscriptions/' + body['id'] + '/suspend', headers=headers['root'])
    response = create_domain(client, headers['root'], body['id'], 'shop.example.test')
    assert response.status_code == 409


def test_patch_status_and_limits_override(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    response = client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                            json={'limits_override': {'max_sites': 2}})
    assert response.status_code == 200
    assert response.json()['limits']['max_sites'] == 2
    assert client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                        json={'limits_override': {'max_sites': -1}}).status_code == 422
    assert client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                        json={'limits_override': {'bogus': 1}}).status_code == 422


def test_patch_plan_change_and_refusal(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    for index in range(2):
        create_domain(client, headers['root'], body['id'], 'a%d.example.test' % index)
    refused = client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                           json={'plan_key': 'micro'})
    assert refused.status_code == 409
    assert refused.json()['detail']['violations']
    assert client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                        json={'status': 'suspended'}).status_code == 200


def test_delete_subscription_requires_confirm(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    settle(client, headers['root'])
    assert client.delete('/subscriptions/' + body['id'] + '?confirm=wrong',
                         headers=headers['root']).status_code == 422


def test_delete_subscription_destroys_everything(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    settle(client, headers['root'])
    response = client.delete('/subscriptions/' + body['id']
                             + '?confirm=one.example.test', headers=headers['root'])
    assert response.status_code == 200
    assert client.get('/subscriptions/' + body['id'],
                      headers=headers['root']).status_code == 404
    with connect(dsn) as db:
        sub = db.execute('SELECT status FROM subscriptions WHERE id=%s',
                         (body['id'],)).fetchone()
        domains = db.execute('SELECT status FROM domains WHERE subscription_id=%s',
                             (body['id'],)).fetchall()
        site = db.execute('SELECT 1 FROM sites WHERE id=%s',
                          (body['site_id'],)).fetchone()
    assert sub['status'] == 'deleted'
    assert {row['status'] for row in domains} == {'deleted'}
    assert site is None
    assert response.json()['runtime'] == 'destroyed'


# ------------------------------------------------------------------ promote
def test_promote_addon_swaps_roles(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    addon = create_domain(client, headers['root'], body['id'],
                          'new.example.test').json()
    settle(client, headers['root'])
    response = client.post('/domains/' + addon['id'] + '/promote',
                           headers=headers['root'])
    assert response.status_code == 200, response.text
    assert response.json()['kind'] == 'primary'
    detail = client.get('/subscriptions/' + body['id'], headers=headers['root']).json()
    assert detail['primary_domain_id'] == addon['id']
    assert detail['primary_hostname'] == 'new.example.test'
    with connect(dsn) as db:
        old = db.execute('SELECT kind FROM domains WHERE id=%s',
                         (body['primary_domain_id'],)).fetchone()
    assert old['kind'] == 'addon'


def test_promote_rejects_alias_and_subdomain_and_primary(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    assert client.post('/domains/' + body['primary_domain_id'] + '/promote',
                       headers=headers['root']).status_code == 409
    alias = create_domain(client, headers['root'], body['id'], 'alias.example.test',
                          'alias', parent_id=body['primary_domain_id']).json()
    assert client.post('/domains/' + alias['id'] + '/promote',
                       headers=headers['root']).status_code == 409
    subdomain = create_domain(client, headers['root'], body['id'],
                              'sub.small.example.test', 'subdomain',
                              parent_id=body['primary_domain_id']).json()
    assert client.post('/domains/' + subdomain['id'] + '/promote',
                       headers=headers['root']).status_code == 409


def test_promote_requires_superadmin(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    addon = create_domain(client, headers['root'], body['id'], 'new.example.test').json()
    assert client.post('/domains/' + addon['id'] + '/promote',
                       headers=headers['r1']).status_code == 403


# ----------------------------------------------------------------- sync-plan
def test_sync_plan_dry_run_returns_diff_without_applying(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    with connect(dsn) as db:
        db.execute("UPDATE service_plans SET limits=jsonb_set(limits,'{max_aliases}','7')"
                   " WHERE key='micro'")
    response = client.post('/subscriptions/' + body['id'] + '/sync-plan',
                           headers=headers['root'], json={'dry_run': True})
    assert response.status_code == 200
    payload = response.json()
    assert payload['applied'] is False
    assert payload['next']['max_aliases'] == 7
    assert payload['diff']['max_aliases'] == {'from': 5, 'to': 7}
    detail = client.get('/subscriptions/' + body['id'], headers=headers['root']).json()
    assert detail['limits']['max_aliases'] == 5


def test_sync_plan_applies_new_snapshot(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    with connect(dsn) as db:
        db.execute("UPDATE service_plans SET limits=jsonb_set(limits,'{max_aliases}','7')"
                   " WHERE key='micro'")
    response = client.post('/subscriptions/' + body['id'] + '/sync-plan',
                           headers=headers['root'], json={})
    assert response.status_code == 200 and response.json()['applied'] is True
    assert client.get('/subscriptions/' + body['id'],
                      headers=headers['root']).json()['limits']['max_aliases'] == 7


def test_sync_plan_refuses_below_usage(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    create_domain(client, headers['root'], body['id'], 'a.example.test')
    with connect(dsn) as db:
        db.execute("UPDATE service_plans SET limits=jsonb_set(limits,'{max_sites}','1')"
                   " WHERE key='small'")
    refused = client.post('/subscriptions/' + body['id'] + '/sync-plan',
                          headers=headers['root'], json={})
    assert refused.status_code == 409
    assert refused.json()['detail']['violations'][0]['limit'] == 'max_sites'


def test_sync_plan_force_requires_confirm_and_applies(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    create_domain(client, headers['root'], body['id'], 'a.example.test')
    with connect(dsn) as db:
        db.execute("UPDATE service_plans SET limits=jsonb_set(limits,'{max_sites}','1')"
                   " WHERE key='small'")
    assert client.post('/subscriptions/' + body['id'] + '/sync-plan',
                       headers=headers['root'],
                       json={'force': True}).status_code == 422
    applied = client.post('/subscriptions/' + body['id'] + '/sync-plan',
                          headers=headers['root'],
                          json={'force': True, 'confirm': 'small.example.test'})
    assert applied.status_code == 200
    assert applied.json()['forced'] is True
    assert client.get('/subscriptions/' + body['id'],
                      headers=headers['root']).json()['limits']['max_sites'] == 1


def test_sync_plan_unknown_subscription(subs):
    client, headers, _, _ = subs
    assert client.post('/subscriptions/' + str(uuid4()) + '/sync-plan',
                       headers=headers['root'], json={}).status_code == 404


# ----------------------------------------------------------------- UI tree
def test_ui_counts_are_role_scoped(subs):
    client, headers, _, _ = subs
    create_sub(client, headers['root'], 'a.example.test')
    create_sub(client, headers['root'], 'b.example.test', owner='u-c2')
    root = client.get('/ui/counts', headers=headers['root']).json()
    assert root['sites'] == 2 + 2  # two demos + two new runtimes
    assert root['domains'] == 2 + 2
    assert root['subscriptions'] == 4
    assert root['customers'] == 2 and root['resellers'] == 2
    own = client.get('/ui/counts', headers=headers['c1']).json()
    assert own['sites'] == 1 and own['subscriptions'] == 1
    assert own['customers'] == 0 and own['resellers'] == 0


def test_ui_counts_alias_and_jobs(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    create_domain(client, headers['root'], body['id'], 'alias.example.test',
                  'alias', parent_id=body['primary_domain_id'])
    counts = client.get('/ui/counts', headers=headers['root']).json()
    assert counts['aliases'] == 1
    assert counts['domains'] == 4  # two demos + primary + alias
    assert counts['jobs_open'] >= 0


def test_ui_menu_role_trees(subs):
    client, headers, _, _ = subs
    root = client.get('/ui/menu', headers=headers['root']).json()
    customer = client.get('/ui/menu', headers=headers['c1']).json()
    reseller = client.get('/ui/menu', headers=headers['r1']).json()
    assert root['role'] == 'superadmin' and customer['role'] == 'customer'
    root_keys = {group['key'] for group in root['groups']}
    assert len(root['groups']) == 5
    assert sum(len(group['items']) for group in root['groups']) == 25
    assert {'home', 'hosting', 'services', 'server', 'profile'} == root_keys
    customer_keys = {group['key'] for group in customer['groups']}
    assert customer_keys == {'home', 'hosting', 'profile'}
    hosting = next(g for g in customer['groups'] if g['key'] == 'hosting')
    assert [i['key'] for i in hosting['items']] == ['domains', 'subscriptions', 'billing']
    reseller_keys = {group['key'] for group in reseller['groups']}
    assert reseller_keys == {'home', 'hosting', 'services', 'server', 'profile'}
    for group in root['groups']:
        for item in group['items']:
            assert {'key', 'label', 'path', 'count', 'status',
                    'disabled', 'tooltip'} <= set(item)
            assert item['path'] == '/#' + group['key'] + '/' + item['key']
    assert not any(item['disabled'] for group in root['groups'] for item in group['items'])


def test_ui_menu_badges_track_counts(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    create_domain(client, headers['root'], body['id'], 'alias.example.test',
                  'alias', parent_id=body['primary_domain_id'])
    # The provisioner thread finishes the primary site in the background; the
    # open-jobs badge must be compared once both reads see the same state.
    settle(client, headers['root'])
    menu = client.get('/ui/menu', headers=headers['root']).json()
    items = {item['key']: item for group in menu['groups'] for item in group['items']}
    counts = client.get('/ui/counts', headers=headers['root']).json()
    assert items['domains']['count'] == counts['domains']
    assert items['subscriptions']['count'] == counts['subscriptions']
    assert items['customers']['count'] == counts['customers']
    assert items['resellers']['count'] == counts['resellers']
    assert items['jobs']['count'] == counts['jobs_open']


# -------------------------------------------------------------- compat path
def test_post_sites_still_works_and_attaches_subscription(subs):
    client, headers, dsn, _ = subs
    customer = client.post('/users', headers=headers['root'], json={
        'username': 'legacycustomer', 'password': PW, 'role': 'customer',
        'reseller_id': 'u-r1'}).json()
    response = client.post('/sites', headers=headers['root'], json={
        'domain': 'legacy.example.test', 'kind': 'php', 'profile': 'micro',
        'owner_id': customer['id'], 'request_id': str(uuid4())})
    assert response.status_code == 202, response.text
    site_id = response.json()['site_id']
    with connect(dsn) as db:
        site = db.execute('SELECT subscription_id FROM sites WHERE id=%s',
                          (site_id,)).fetchone()
        domain = db.execute('SELECT kind,hostname FROM domains WHERE site_id=%s',
                            (site_id,)).fetchone()
    assert site['subscription_id']
    assert (domain['kind'], domain['hostname']) == ('primary', 'legacy.example.test')


def test_usage_counts_mailboxes_and_databases(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    with connect(dsn) as db:
        domain_id = db.execute(
            "INSERT INTO mail_domains(site_id,domain) VALUES(%s,'one.example.test')"
            ' RETURNING id', (body['site_id'],)).fetchone()['id']
        db.execute("INSERT INTO mailboxes(domain_id,local_part,password_crypt) VALUES"
                   "(%s,'info','{SHA512-CRYPT}$6$aaaaaaaaaaaaaaaa$' || repeat('b',86))",
                   (domain_id,))
        db.execute("INSERT INTO site_databases(site_id,name,username,status) VALUES"
                   "(%s,'onedb','oneuser','ready')", (body['site_id'],))
    usage = client.get('/subscriptions/' + body['id'],
                       headers=headers['root']).json()['usage']
    assert usage['mailboxes'] == 1 and usage['databases'] == 1
    with connect(dsn) as db:
        db.execute("UPDATE service_plans SET limits=jsonb_set(limits,'{max_mailboxes}','0')"
                   " WHERE key='micro'")
    refused = client.post('/subscriptions/' + body['id'] + '/sync-plan',
                          headers=headers['root'], json={})
    assert refused.status_code == 409
    assert any(item['limit'] == 'max_mailboxes'
               for item in refused.json()['detail']['violations'])


def test_open_alerts_are_scoped_in_counts(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    with connect(dsn) as db:
        db.execute("INSERT INTO alerts(fingerprint,rule,severity,site_id,summary)"
                   " VALUES('0123456789abcdef','disk_low','warning',%s,'Disk low')",
                   (body['site_id'],))
    assert client.get('/ui/counts', headers=headers['root']).json()['open_alerts'] == 1
    assert client.get('/ui/counts', headers=headers['c1']).json()['open_alerts'] == 1
    assert client.get('/ui/counts', headers=headers['c2']).json()['open_alerts'] == 0


def test_deleted_status_filter_is_superadmin_only(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])
    settle(client, headers['root'])
    client.delete('/subscriptions/' + body['id'] + '?confirm=one.example.test',
                  headers=headers['root'])
    assert client.get('/subscriptions?status=deleted',
                      headers=headers['root']).json()['total'] == 1
    assert client.get('/subscriptions?status=deleted',
                      headers=headers['c1']).status_code == 200


def test_resource_limit_hook_for_mail_and_database_modules(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    with connect(dsn) as db:
        with pytest.raises(HTTPException) as error:
            enforce_resource_limit(db, body['site_id'], 'sites')
        assert error.value.status_code == 422
        usage = enforce_resource_limit(db, body['site_id'], 'domains')
        assert usage['domains'] == 1


def test_alias_invocation_is_stdin_only(monkeypatch):
    captured = {}

    class Result:
        stdout = b'{"status":"ok"}'
        returncode = 0

    def run(argv, **kwargs):
        captured['argv'] = argv
        captured['input'] = kwargs['input']
        return Result()

    monkeypatch.setattr(subscription_api.subprocess, 'run', run)
    subscription_api.invoke_alias_helper('add', {
        'action': 'add', 'hostname': 'alias.example.test',
        'target_domain': 'one.example.test'})
    assert captured['argv'] == ['/usr/bin/sudo', '-n',
                                '/usr/local/sbin/cloudpanel-domain-alias']
    assert b'"action": "add"' in captured['input']


def test_alias_helper_error_shape_maps_to_http(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    settle(client, headers['root'])  # no provisioner thread racing the second app
    broken = FakeAlias(status='failed', code='hostname_in_use')
    broken.__call__ = lambda action, payload: {
        'status': 'error', 'error': 'hostname_in_use: Hostname has its own vhost'}
    with TestClient(build(dsn, broken)) as second:
        response = second.post('/subscriptions/' + body['id'] + '/domains',
                               headers=headers['root'], json={
                                   'hostname': 'alias.example.test', 'kind': 'alias',
                                   'parent_id': body['primary_domain_id']})
        assert response.status_code == 409


def test_capacity_preview_matches_the_admission_gate(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    response = client.get('/subscriptions/' + body['id'] + '/capacity',
                          headers=headers['root'])
    assert response.status_code == 200, response.text
    cap = response.json()
    host = cap['host']
    assert host['profile'] == 'small'
    assert host['requested'] == {'ram_mb': 256, 'cpu_millis': 500}
    assert host['used']['ram_mb'] == 256 and host['fits'] is True
    assert host['remaining']['ram_mb'] == host['limits']['ram_mb'] - 256
    addon = cap['kinds']['addon']
    keys = [check['key'] for check in addon['checks']]
    assert keys == ['max_addon', 'max_sites', 'max_domains']
    # A limit of 0 blocks, exactly like enforce(): the preview must say so.
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits = jsonb_set(limits,'{max_aliases}','0')"
                   ' WHERE id=%s', (body['id'],))
        db.execute('UPDATE sites SET ram_mb=%s WHERE id=%s',
                   (host['limits']['ram_mb'], body['site_id']))
    cap = client.get('/subscriptions/' + body['id'] + '/capacity',
                     headers=headers['root']).json()
    assert cap['kinds']['alias']['allowed'] is False
    assert cap['kinds']['alias']['blocked_by'] == ['max_aliases']
    assert cap['host']['fits'] is False and cap['host']['runtimes_left'] == 0
    rejected = create_domain(client, headers['root'], body['id'],
                             'alias.example.test', 'alias',
                             parent_id=body['primary_domain_id'])
    assert rejected.status_code == 422 and 'max_aliases' in rejected.text


def test_capacity_preview_is_scoped(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'])  # owned by c1 under r1
    assert client.get('/subscriptions/' + body['id'] + '/capacity',
                      headers=headers['r1']).status_code == 200
    assert client.get('/subscriptions/' + body['id'] + '/capacity',
                      headers=headers['r2']).status_code == 404


# ------------------------------------------------- plan profile and Micro (#3, #1)
def test_plan_profile_is_an_explicit_plan_field(subs):
    client, headers, dsn, _ = subs
    plans = {plan['key']: plan for plan in
             client.get('/service-plans', headers=headers['root']).json()['plans']}
    # Existing plans keep exactly what the key used to imply.
    assert plans['micro']['profile'] == 'micro' and plans['micro']['runtime']['profile'] == 'micro'
    assert plans['small']['profile'] == 'small' and plans['small']['runtime']['profile'] == 'small'
    limits = dict(plans['small']['limits'])
    # A new plan gets the profile it is given, whatever its key is called.
    assert client.post('/service-plans', headers=headers['root'], json={
        'key': 'big-one', 'name': 'Big', 'limits': limits, 'profile': 'small'}).status_code == 201
    assert client.post('/service-plans', headers=headers['root'], json={
        'key': 'plain', 'name': 'Plain', 'limits': limits}).json()['profile'] == 'micro'
    body = create_sub(client, headers['root'], 'bigone.example.test', plan='big-one')
    cap = client.get('/subscriptions/' + body['id'] + '/capacity', headers=headers['root']).json()
    assert cap['host']['profile'] == 'small'
    assert cap['host']['requested'] == {'ram_mb': 256, 'cpu_millis': 500}
    with connect(dsn) as db:
        site = db.execute('SELECT profile,ram_mb FROM sites WHERE id=%s', (body['site_id'],)).fetchone()
    assert site['profile'] == 'small' and site['ram_mb'] == 256
    patched = client.patch('/service-plans/big-one', headers=headers['root'], json={'profile': 'micro'})
    assert patched.status_code == 200 and patched.json()['profile'] == 'micro'
    assert client.patch('/service-plans/big-one', headers=headers['root'],
                        json={'profile': 'huge'}).status_code == 422


def test_micro_plan_is_single_site(subs):
    client, headers, dsn, _ = subs
    micro = next(plan for plan in client.get('/service-plans', headers=headers['root'])
                 .json()['plans'] if plan['key'] == 'micro')
    assert micro['limits']['max_addon'] == 0 and micro['limits']['max_subdomains'] == 0
    assert micro['limits']['max_aliases'] == 5 and micro['limits']['max_sites'] == 1
    body = create_sub(client, headers['root'], 'single.example.test')
    for kind, key, host, extra in (
            ('addon', 'max_addon', 'other-addon.example.test', {}),
            ('subdomain', 'max_subdomains', 'sub.single.example.test',
             {'parent_id': body['primary_domain_id']})):
        refused = create_domain(client, headers['root'], body['id'], host, kind, **extra)
        assert refused.status_code == 422 and key in refused.text
    alias = create_domain(client, headers['root'], body['id'], 'free-alias.example.test',
                          'alias', parent_id=body['primary_domain_id'])
    assert alias.status_code == 201, alias.text
    cap = client.get('/subscriptions/' + body['id'] + '/capacity', headers=headers['root']).json()
    assert cap['kinds']['addon']['allowed'] is False and cap['kinds']['subdomain']['allowed'] is False
    assert cap['kinds']['alias']['allowed'] is True


# ------------------------------------------------- cross-tenant hostname isolation
def test_cross_subscription_subdomain_is_rejected(subs):
    client, headers, _, _ = subs
    victim = create_sub(client, headers['r1'], hostname='victim.example.test')
    for hostname in ('shop.victim.example.test', 'a.b.victim.example.test'):
        response = client.post('/subscriptions', headers=headers['r2'], json={
            'hostname': hostname, 'plan_key': 'micro', 'owner_user_id': 'u-c2'})
        assert response.status_code == 409, response.text
        assert response.json()['detail'] == subscription_api.HOSTNAME_OVERLAP_MESSAGE
    own = create_sub(client, headers['r2'], hostname='attacker.example.test', owner='u-c2')
    for kind, extra in (('addon', {}), ('alias', {'parent_id': own['primary_domain_id']})):
        response = create_domain(client, headers['r2'], own['id'],
                                 'shop.victim.example.test', kind, **extra)
        assert response.status_code == 409, (kind, response.text)
    assert victim['id']


def test_cross_subscription_parent_is_rejected(subs):
    client, headers, _, _ = subs
    create_sub(client, headers['r1'], hostname='shop.parent.example.test')
    response = client.post('/subscriptions', headers=headers['r2'], json={
        'hostname': 'parent.example.test', 'plan_key': 'micro', 'owner_user_id': 'u-c2'})
    assert response.status_code == 409
    assert response.json()['detail'] == subscription_api.HOSTNAME_OVERLAP_MESSAGE
    own = create_sub(client, headers['r2'], hostname='other.example.test', owner='u-c2')
    response = create_domain(client, headers['r2'], own['id'], 'parent.example.test',
                             'alias', parent_id=own['primary_domain_id'])
    assert response.status_code == 409


def test_same_subscription_subdomain_and_alias_are_allowed(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['r1'], hostname='mine.example.test')
    sub = create_domain(client, headers['r1'], body['id'], 'blog.mine.example.test',
                        'subdomain', parent_id=body['primary_domain_id'])
    assert sub.status_code == 201, sub.text
    alias = create_domain(client, headers['r1'], body['id'], 'shop.mine.example.test',
                          'alias', parent_id=body['primary_domain_id'])
    assert alias.status_code == 201, alias.text


def test_deleted_foreign_domain_does_not_block(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['r1'], hostname='gone.example.test')
    with connect(dsn) as db:
        db.execute("UPDATE domains SET status='deleted',deleted_at=now() WHERE id=%s",
                   (body['primary_domain_id'],))
    create_sub(client, headers['r2'], hostname='shop.gone.example.test', owner='u-c2')


def test_panel_and_mail_hostnames_are_reserved(subs, monkeypatch):
    client, headers, dsn, _ = subs
    monkeypatch.setenv('CONTROL_BROWSER_ORIGINS', 'https://cp1.host.example.test')
    with connect(dsn) as db:
        db.execute("UPDATE mail_hosting_settings SET hostname='mx1.host.example.test'")
    for hostname in ('cp1.host.example.test', 'x.cp1.host.example.test',
                     'mx1.host.example.test', 'a.mx1.host.example.test'):
        response = client.post('/subscriptions', headers=headers['r1'], json={
            'hostname': hostname, 'plan_key': 'micro', 'owner_user_id': 'u-c1'})
        assert response.status_code == 409, (hostname, response.text)
        assert response.json()['detail'] == subscription_api.HOSTNAME_RESERVED_MESSAGE
    # The parent of the panel host may still be a hosted customer domain.
    create_sub(client, headers['r1'], hostname='host.example.test')


def test_reseller_plan_allowlist(pg_dsn, tmp_path):
    """Resellers never get the hidden legacy plan, and only their allowed plans
    once the superadmin sets a list."""
    import secrets as _s
    from fastapi.testclient import TestClient as _TC
    from app import create_app as _create
    from database import connect as _connect
    from identity import digest as _digest
    tokens = {n: _s.token_urlsafe(32) for n in ('root', 'r1')}
    token_file = tmp_path / 'token'; token_file.write_text('t' * 48)
    app = _create(token_file, tmp_path / 'state', runner=lambda *a, **k: {'ok': True},
                  dsn=pg_dsn, legacy_enabled=False)
    with _TC(app) as client:
        with _connect(pg_dsn) as db:
            db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                       "('u-root','root','x','superadmin'),('u-r1','r1','x','reseller')")
            for name, uid in (('root', 'u-root'), ('r1', 'u-r1')):
                db.execute("INSERT INTO sessions(token_hash,user_id,expires_at)"
                           " VALUES(%s,%s,now()+interval '1 hour')", (_digest(tokens[name]), uid))
        h = {n: {'Authorization': 'Bearer ' + t} for n, t in tokens.items()}
        keys = lambda who: {p['key'] for p in client.get('/service-plans', headers=h[who]).json()['plans']}
        assert 'legacy' in keys('root') and 'legacy' not in keys('r1')
        assert client.put('/resellers/u-r1/plans', headers=h['r1'], json={'plan_keys': []}).status_code == 403
        assert client.put('/resellers/u-r1/plans', headers=h['root'], json={'plan_keys': ['legacy']}).status_code == 422
        assert client.put('/resellers/u-r1/plans', headers=h['root'], json={'plan_keys': ['nope']}).status_code == 422
        assert client.put('/resellers/u-r1/plans', headers=h['root'], json={'plan_keys': ['micro']}).status_code == 200
        assert keys('r1') == {'micro'}
        got = client.get('/resellers/u-r1/plans', headers=h['root']).json()
        assert got['plan_keys'] == ['micro'] and not got['all_plans']
        refused = client.post('/subscriptions', headers=h['r1'], json={
            'owner_user_id': 'nobody', 'plan_key': 'small', 'hostname': 'x-plan.test'})
        assert refused.status_code == 403


# --------------------------------------------- suspension and delete ordering
def test_delete_suspended_subscription_and_retry_half_deleted(subs):
    client, headers, dsn, _ = subs
    applied = []
    client.app.state.suspend_apply = lambda: applied.append(1) or True
    for half_deleted in (False, True):
        host = 'susp%d.example.test' % half_deleted
        body = create_sub(client, headers['root'], hostname=host)
        settle(client, headers['root'])
        assert client.post('/subscriptions/' + body['id'] + '/suspend',
                           headers=headers['root']).status_code == 200
        if half_deleted:
            # What the old code left behind: everything gone, the row suspended.
            with connect(dsn) as db:
                subscription_api.purge_site_rows(db, body['site_id'])
                db.execute("UPDATE domains SET status='deleted',deleted_at=now()"
                           ' WHERE subscription_id=%s', (body['id'],))
        applied.clear()
        response = client.delete('/subscriptions/' + body['id'] + '?confirm=' + host,
                                 headers=headers['root'])
        assert response.status_code == 200, response.text
        assert applied  # the 503 map no longer lists the hostname
        with connect(dsn) as db:
            row = db.execute('SELECT status,suspended_at,suspend_reason,suspend_source'
                             ' FROM subscriptions WHERE id=%s', (body['id'],)).fetchone()
        assert dict(row) == {'status': 'deleted', 'suspended_at': None,
                             'suspend_reason': None, 'suspend_source': None}


def test_delete_suspended_domain_refreshes_the_suspension_map(subs):
    client, headers, _, _ = subs
    body = small_sub(client, headers['root'])
    domain = create_domain(client, headers['root'], body['id'], 'shop.example.test').json()
    settle(client, headers['root'])
    applied = []
    client.app.state.suspend_apply = lambda: applied.append(1) or True
    assert client.post('/domains/' + domain['id'] + '/suspend',
                       headers=headers['root']).status_code == 200
    applied.clear()
    assert client.delete('/domains/' + domain['id'] + '?confirm=shop.example.test',
                         headers=headers['root']).status_code == 200
    assert applied == [1]


@pytest.mark.parametrize('job_status', ['running', 'provisioning'])
def test_delete_checks_the_whole_tree_before_removing_anything(subs, monkeypatch, job_status):
    client, headers, dsn, _ = subs
    monkeypatch.setenv('CONTROL_ADMISSION_RAM_MB', '2048')  # room for three small runtimes
    monkeypatch.setenv('CONTROL_ADMISSION_CPU_MILLIS', '4000')
    body = small_sub(client, headers['root'])
    addon = create_domain(client, headers['root'], body['id'], 'shop.example.test').json()
    settle(client, headers['root'])
    child = create_domain(client, headers['root'], body['id'], 'a.shop.example.test',
                          'subdomain', parent_id=addon['id']).json()
    settle(client, headers['root'])
    removed = []
    client.app.state.mail_destroy = lambda host: removed.append(('mail', host))
    client.app.state.dns_destroy = lambda domain_id: removed.append(('dns', domain_id))
    client.app.state.site_destroyer.calls.clear()
    with connect(dsn) as db:
        db.execute("INSERT INTO jobs(id,operation,status,site_id)"
                   " VALUES('busy-job','create-database',%s,%s)", (job_status, child['site_id']))
    for path in ('/domains/' + addon['id'] + '?confirm=shop.example.test',
                 '/subscriptions/' + body['id'] + '?confirm=small.example.test'):
        assert client.delete(path, headers=headers['root']).status_code == 409
    assert removed == [] and client.app.state.site_destroyer.calls == []
    with connect(dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM domains WHERE subscription_id=%s"
                          " AND status='deleted'", (body['id'],)).fetchone()['n'] == 0
        db.execute("UPDATE jobs SET status='failed' WHERE id='busy-job'")
    assert client.delete('/domains/' + addon['id'] + '?confirm=shop.example.test',
                         headers=headers['root']).status_code == 200
    assert ('mail', 'shop.example.test') in removed


def test_patch_suspend_is_a_manual_suspension(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    with connect(dsn) as db:
        # Left behind by an earlier billing suspension that PATCH resumed.
        db.execute("UPDATE subscriptions SET suspend_source='billing' WHERE id=%s", (body['id'],))
    source = lambda: suspend_source(dsn, body['id'])
    assert client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                        json={'status': 'suspended'}).status_code == 200
    assert source() == 'manual'
    assert client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                        json={'status': 'active'}).status_code == 200
    assert source() is None


def suspend_source(dsn, subscription_id):
    with connect(dsn) as db:
        return db.execute('SELECT suspend_source FROM subscriptions WHERE id=%s',
                          (subscription_id,)).fetchone()['suspend_source']


def test_suspended_site_cannot_go_live_through_retry_or_alias(subs):
    client, headers, dsn, alias = subs
    body = create_sub(client, headers['root'])
    settle(client, headers['root'])
    domain_id = body['primary_domain_id']
    # Only the domain is suspended: an alias would serve it under a new name.
    assert client.post('/domains/' + domain_id + '/suspend',
                       headers=headers['root']).status_code == 200
    refused = create_domain(client, headers['root'], body['id'], 'alias.example.test',
                            'alias', parent_id=domain_id)
    assert refused.status_code == 409 and 'add' not in alias.actions()
    # A failed site of a suspended subscription cannot be provisioned again.
    assert client.post('/subscriptions/' + body['id'] + '/suspend',
                       headers=headers['root']).status_code == 200
    with connect(dsn) as db:
        db.execute("UPDATE sites SET state='failed' WHERE id=%s", (body['site_id'],))
        db.execute("UPDATE domains SET status='failed' WHERE id=%s", (domain_id,))
    retry = lambda: client.post('/sites/' + body['site_id'] + '/retry', headers=headers['root'])
    assert retry().status_code == 409
    assert client.post('/subscriptions/' + body['id'] + '/resume',
                       headers=headers['root']).status_code == 200
    assert retry().status_code == 202


def test_site_that_finishes_while_suspended_stays_suspended(pg_dsn):
    """A 'failed' domain is skipped by the suspension; a retry that was already
    running must not publish it."""
    applied = []

    def provisioner(site_id):
        with connect(pg_dsn) as db:
            row = db.execute('SELECT subscription_id FROM sites WHERE id=%s', (site_id,)).fetchone()
            db.execute("UPDATE domains SET status='failed' WHERE site_id=%s", (site_id,))
            subscription_api.suspend_rows(db, row['subscription_id'], 'manual')
        return {'status': 'ready'}

    app = build(pg_dsn, provisioner=provisioner)
    app.state.suspend_apply = lambda: applied.append(1) or True
    with TestClient(app) as client:
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                       "('u-root','root',%s,'superadmin')", (PASSWORDS.hash(PW),))
            db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                       "('u-c1','c1','x','customer')")
        token = client.post('/auth/login', json={'username': 'root', 'password': PW}).json()
        root = {'Authorization': 'Bearer ' + token['access_token']}
        body = create_sub(client, root)
        settle(client, root)
        with connect(pg_dsn) as db:
            status = db.execute('SELECT status FROM domains WHERE id=%s',
                                (body['primary_domain_id'],)).fetchone()['status']
    assert status == 'suspended' and applied


def test_post_sites_respects_the_reseller_plan_list(subs):
    client, headers, dsn, _ = subs

    def post(who, host, profile='micro'):
        return client.post('/sites', headers=headers[who], json={
            'domain': host, 'kind': 'php', 'profile': profile, 'owner_id': owner,
            'request_id': str(uuid4())})

    owner = client.post('/users', headers=headers['root'], json={
        'username': 'plancustomer', 'password': PW, 'role': 'customer',
        'reseller_id': 'u-r1'}).json()['id']
    allow = lambda *keys: client.put('/resellers/u-r1/plans', headers=headers['root'],
                                     json={'plan_keys': list(keys)}).status_code
    assert allow('small') == 200
    assert post('r1', 'plan-a.example.test').status_code == 403
    assert post('root', 'plan-b.example.test').status_code == 202
    settle(client, headers['root'])
    assert allow('micro') == 200
    assert post('r1', 'plan-c.example.test', 'small').status_code == 403
    assert post('r1', 'plan-d.example.test').status_code == 202
    settle(client, headers['root'])
