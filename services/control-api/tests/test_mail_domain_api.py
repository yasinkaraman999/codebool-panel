"""Per-domain Mail tab API: scoping, limits, confirmations, secrets, helper mapping."""
import json
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

import mail_domain_api as domain_mail
from app import create_app
from database import connect as pg_connect
from test_identity import auth  # noqa: F401  (shared fixture)

HASH = '{SHA512-CRYPT}$6$' + 'a' * 16 + '$' + 'b' * 86
PASSWORD = 'CorrectHorseBattery'
PLAN_LIMITS = {
    'max_sites': 1, 'max_domains': 5, 'max_addon': 0, 'max_subdomains': 0,
    'max_aliases': 0, 'max_disk_mb': 512, 'max_mailboxes': 10,
    'max_databases': 1,
    'hosting_kinds': ['standard', 'mail_only', 'dns_only'],
}


class FakeHelper:
    def __init__(self):
        self.calls = []
        self.fail = set()
        self.dkim = {}
        self.mailboxes = {}

    def __call__(self, action, payload):
        if action in self.fail:
            raise RuntimeError('helper exploded: do-not-leak')
        self.calls.append((action, payload))
        if action == 'status':
            return {
                'status': 'ok',
                'services': {name: {'actual': 'active'}
                             for name in ('postfix', 'dovecot', 'opendkim')},
                'mailboxes': self.mailboxes,
                'dkim': self.dkim,
            }
        if action == 'service-state':
            desired = bool(payload.get('desired'))
            actual = 'active' if desired else 'inactive'
            if payload.get('service') == 'stack':
                results = {name: {'desired': desired, 'actual': actual, 'error': None}
                           for name in ('postfix', 'dovecot', 'opendkim')}
            else:
                results = {payload['service']: {'desired': desired,
                                                'actual': actual, 'error': None}}
            return {'status': 'ok', 'actual': actual, 'results': results}
        if action == 'dkim-generate':
            return {'public_key': 'MIIBFAKEKEY'}
        return {'status': 'ok'}

    def actions(self):
        return [action for action, _ in self.calls]

    def payload(self, action):
        return [payload for name, payload in self.calls if name == action][-1]


def fake_hash(password):
    assert password
    return HASH


def app_authenticate(app):
    for route in app.routes:
        if getattr(route, 'path', None) == '/domains/{domain_id}':
            dependencies = getattr(getattr(route, 'dependant', None), 'dependencies', [])
            if dependencies:
                return dependencies[0].call
    raise AssertionError('authenticate dependency not found')


def client_for(dsn, helper):
    app = create_app(dsn=dsn, runner=lambda *a: {'ok': True},
                     mail_helper=helper, mail_hasher=fake_hash)
    domain_mail.install_mail_domains(
        app, lambda: pg_connect(dsn), app_authenticate(app),
        helper=helper, hasher=fake_hash)
    return TestClient(app)


@pytest.fixture
def mail(auth):
    _, admin, login, user, password, dsn = auth
    helper = FakeHelper()
    with client_for(dsn, helper) as client:
        yield client, admin, login, user, helper, dsn


def make_plan(client, admin, key='mailplan', **overrides):
    limits = dict(PLAN_LIMITS)
    limits.update(overrides)
    response = client.post('/service-plans', headers=admin,
                           json={'key': key, 'name': key.title(), 'limits': limits})
    assert response.status_code == 201, response.text
    return response.json()


def make_subscription(client, admin, owner_id, hostname, plan='micro',
                      kind='mail_only'):
    response = client.post('/subscriptions', headers=admin, json={
        'hostname': hostname, 'plan_key': plan, 'owner_user_id': owner_id,
        'hosting_kind': kind})
    assert response.status_code == 201, response.text
    return response.json()


def owner_id(client, admin, user, name='owner', role='customer', reseller=None):
    if role == 'customer' and reseller is None:
        reseller = user(name + '-res', 'reseller')['id']
    if role == 'customer':
        assert client.put('/resellers/' + reseller + '/quota', headers=admin,
                          json={'max_customers': 8, 'max_sites': 8,
                                'ram_mb': 512, 'cpu_millis': 1000}).status_code == 200
    return user(name, role, reseller)['id']


def enable_stack(client, admin):
    response = client.post('/admin/mail/services/stack', headers=admin,
                           json={'on': True, 'confirm': 'etkinleştir'})
    assert response.status_code == 200, response.text


def disable_stack(client, admin):
    response = client.post('/admin/mail/services/stack', headers=admin,
                           json={'on': False, 'confirm': ''})
    assert response.status_code == 200, response.text


def enable_domain(client, headers, domain_id):
    response = client.post('/domains/' + domain_id + '/mail/enable',
                           headers=headers, json={})
    assert response.status_code == 200, response.text
    return response.json()


def add_mailbox(client, headers, domain_id, local='info', **extra):
    response = client.post('/domains/' + domain_id + '/mail/mailboxes',
                           headers=headers,
                           json={'local_part': local, 'quota_mb': 1024, **extra})
    assert response.status_code == 201, response.text
    return response.json()


def assert_no_secret(payload):
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            assert lowered not in (
                'password_crypt', 'password_hash', 'passwordcrypt'), key
            if lowered == 'password':
                raise AssertionError('password field leaked outside one-time payload')
            assert_no_secret(value)
    elif isinstance(payload, list):
        for item in payload:
            assert_no_secret(item)
    elif isinstance(payload, str):
        assert '{SHA512-CRYPT}' not in payload
        assert HASH not in payload


def seeded(auth):
    client, admin, login, user, helper, dsn = auth
    return client, admin, login, user, helper, dsn


# ------------------------------------------------------------------ authentication
def test_endpoints_require_authentication(mail):
    client, admin, _, _, _, dsn = mail
    domain_id = str(uuid4())
    for method, path in (
            ('get', '/domains/' + domain_id + '/mail'),
            ('get', '/domains/' + domain_id + '/mail/mailboxes'),
            ('post', '/domains/' + domain_id + '/mail/enable')):
        response = client.request(method.upper(), path,
                                  json={} if method == 'post' else None)
        assert response.status_code == 401, (method, path, response.text)


# ------------------------------------------------------------------------- scoping
def test_read_reports_disabled_domain_without_mail_row(mail):
    client, admin, login, user, _, _ = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'disabled.example.test')
    body = client.get('/domains/' + sub['primary_domain_id'] + '/mail',
                      headers=admin).json()
    assert body['enabled'] is False
    assert body['mail_domain'] is None
    assert body['domain']['hostname'] == 'disabled.example.test'
    assert body['mail_hostname'] == 'mail.acmehost.example'
    assert body['counts'] == {'mailboxes': 0, 'active_mailboxes': 0,
                              'aliases': 0, 'active_aliases': 0,
                              'forwarders': 0, 'autoresponders': 0}


def test_domain_of_another_subscription_is_404(mail):
    client, admin, login, user, _, _ = mail
    a = owner_id(client, admin, user, 'idor-a')
    b = owner_id(client, admin, user, 'idor-b')
    sub_a = make_subscription(client, admin, a, 'a.example.test')
    sub_b = make_subscription(client, admin, b, 'b.example.test')
    headers = login('idor-a')
    assert client.get('/domains/' + sub_a['primary_domain_id'] + '/mail',
                      headers=headers).status_code == 200
    assert client.get('/domains/' + sub_b['primary_domain_id'] + '/mail',
                      headers=headers).status_code == 404


def test_invalid_and_deleted_domains_are_404(mail):
    client, admin, login, user, _, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'gone.example.test')
    assert client.get('/domains/not-a-uuid/mail', headers=admin).status_code == 404
    with pg_connect(dsn) as db:
        db.execute("UPDATE domains SET status='deleted',deleted_at=now() WHERE id=%s",
                   (sub['primary_domain_id'],))
    assert client.get('/domains/' + sub['primary_domain_id'] + '/mail',
                      headers=admin).status_code == 404


def test_reseller_sees_only_own_subscriptions(mail):
    client, admin, login, user, _, _ = mail
    r1 = user('res-one', 'reseller')
    r2 = user('res-two', 'reseller')
    c1 = owner_id(client, admin, user, 'res-c1', reseller=r1['id'])
    sub = make_subscription(client, admin, c1, 'reseller.example.test')
    assert client.get('/domains/' + sub['primary_domain_id'] + '/mail',
                      headers=login('res-one')).status_code == 200
    assert client.get('/domains/' + sub['primary_domain_id'] + '/mail',
                      headers=login('res-two')).status_code == 404


# --------------------------------------------------------------------- enable
def test_enable_creates_mail_domain_and_audits(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'enable.example.test')
    enable_stack(client, admin)
    body = enable_domain(client, admin, sub['primary_domain_id'])
    assert body['enabled'] is True
    assert body['mail_domain']['active'] is True
    assert 'domain-apply' in helper.actions()
    assert helper.payload('domain-apply')['domain'] == 'enable.example.test'
    with pg_connect(dsn) as db:
        row = db.execute("SELECT * FROM mail_domains WHERE domain='enable.example.test'"
                         ).fetchone()
        assert row and row['active'] is True
        assert db.execute("SELECT mail_enabled FROM domains WHERE id=%s",
                          (sub['primary_domain_id'],)).fetchone()['mail_enabled'] is True
        event = db.execute("SELECT event,detail FROM mail_events"
                           " WHERE event='domain-create' ORDER BY id DESC").fetchone()
        assert event and event['detail']['action'] == 'enable'


def test_enable_is_idempotent(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'idem.example.test')
    enable_stack(client, admin)
    first = enable_domain(client, admin, sub['primary_domain_id'])
    helper.calls.clear()
    second = enable_domain(client, admin, sub['primary_domain_id'])
    assert first['enabled'] is second['enabled'] is True
    assert 'domain-apply' not in helper.actions()
    with pg_connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM mail_domains'
                          " WHERE domain='idem.example.test'").fetchone()['n'] == 1


def test_enable_requires_the_stack(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'stackoff.example.test')
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/enable',
                           headers=admin, json={})
    assert response.status_code == 503
    assert 'domain-apply' not in helper.actions()
    with pg_connect(dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM mail_domains"
                          " WHERE domain='stackoff.example.test'").fetchone()['n'] == 0


def test_enable_requires_an_active_subscription(mail):
    client, admin, login, user, _, _ = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'susp.example.test')
    enable_stack(client, admin)
    assert client.post('/subscriptions/' + sub['id'] + '/suspend',
                       headers=admin).status_code == 200
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/enable',
                           headers=admin, json={})
    assert response.status_code == 409


def test_dns_only_subscription_cannot_enable_mail(mail):
    client, admin, login, user, _, _ = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'dnsonly.example.test',
                            kind='dns_only')
    enable_stack(client, admin)
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/enable',
                           headers=admin, json={})
    assert response.status_code == 422


def test_plan_without_mail_kind_cannot_enable_mail(mail):
    client, admin, login, user, _, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'nomailkind.example.test')
    enable_stack(client, admin)
    with pg_connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=jsonb_set(limits,"
                   " '{hosting_kinds}', '[\"dns_only\"]') WHERE id=%s", (sub['id'],))
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/enable',
                           headers=admin, json={})
    assert response.status_code == 422


def test_enable_with_create_dns_is_501_and_writes_nothing(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'createdns.example.test')
    enable_stack(client, admin)
    helper.calls.clear()
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/enable',
                           headers=admin, json={'create_dns': True})
    assert response.status_code == 501
    assert 'domain-apply' not in helper.actions()
    with pg_connect(dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM mail_domains"
                          " WHERE domain='createdns.example.test'").fetchone()['n'] == 0


def test_enable_helper_failure_is_503_and_writes_nothing(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'enablefail.example.test')
    enable_stack(client, admin)
    helper.fail = {'domain-apply'}
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/enable',
                           headers=admin, json={})
    assert response.status_code == 503
    assert 'do-not-leak' not in response.text
    with pg_connect(dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM mail_domains"
                          " WHERE domain='enablefail.example.test'").fetchone()['n'] == 0


# -------------------------------------------------------------------- disable
def test_disable_requires_typed_confirmation(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'disconf.example.test')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/disable',
                           headers=admin, json={'confirm': 'wrong'})
    assert response.status_code == 422
    with pg_connect(dsn) as db:
        assert db.execute("SELECT active FROM mail_domains"
                          " WHERE domain='disconf.example.test'").fetchone()['active']


def test_disable_deactivates_but_keeps_mailboxes(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'disable.example.test')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    add_mailbox(client, admin, sub['primary_domain_id'])
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/disable',
                           headers=admin, json={'confirm': 'DISABLE.example.test.'})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['enabled'] is False
    assert body['counts']['mailboxes'] == 1
    assert helper.payload('domain-apply')['active'] is False
    with pg_connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM mailboxes mb JOIN mail_domains md'
                          " ON md.id=mb.domain_id WHERE md.domain='disable.example.test'"
                          ).fetchone()['n'] == 1


def test_disable_is_idempotent(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'disidem.example.test')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    body = {'confirm': 'disidem.example.test'}
    assert client.post('/domains/' + sub['primary_domain_id'] + '/mail/disable',
                       headers=admin, json=body).status_code == 200
    helper.calls.clear()
    assert client.post('/domains/' + sub['primary_domain_id'] + '/mail/disable',
                       headers=admin, json=body).status_code == 200
    assert 'domain-apply' not in helper.actions()


def test_disable_helper_failure_keeps_state(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'disfail.example.test')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    helper.fail = {'domain-apply'}
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/disable',
                           headers=admin, json={'confirm': 'disfail.example.test'})
    assert response.status_code == 503
    with pg_connect(dsn) as db:
        row = db.execute("SELECT active FROM mail_domains"
                         " WHERE domain='disfail.example.test'").fetchone()
        enabled = db.execute('SELECT mail_enabled FROM domains WHERE id=%s',
                             (sub['primary_domain_id'],)).fetchone()
        assert row['active'] is True and enabled['mail_enabled'] is True


# ------------------------------------------------------------------- mailboxes
def mailbox_setup(mail, hostname='boxes.example.test'):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user, 'box-' + hostname.split('.')[0])
    sub = make_subscription(client, admin, owner, hostname)
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    return client, admin, login, user, helper, dsn, sub


def test_mailbox_create_returns_password_once_and_stores_hash(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail)
    body = add_mailbox(client, admin, sub['primary_domain_id'], 'info',
                       password=PASSWORD)
    assert body['password'] == PASSWORD and body['one_time'] is True
    assert body['email'] == 'info@boxes.example.test'
    assert helper.payload('mailbox-set')['password_crypt'].startswith('{SHA512-CRYPT}')
    assert PASSWORD not in json.dumps(helper.payload('mailbox-set'))
    with pg_connect(dsn) as db:
        row = db.execute('SELECT password_crypt FROM mailboxes WHERE local_part=%s',
                         ('info',)).fetchone()
        assert row['password_crypt'] == HASH
    listed = client.get('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes',
                        headers=admin).json()
    assert_no_secret(listed)
    assert 'password' not in json.dumps(listed)


def test_mailbox_create_generates_password_when_omitted(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'gen.example.test')
    body = add_mailbox(client, admin, sub['primary_domain_id'])
    assert isinstance(body['password'], str) and len(body['password']) >= 12
    assert body['one_time'] is True


def test_mailbox_create_requires_enabled_domain(mail):
    client, admin, login, user, _, _ = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'notenabled.example.test')
    enable_stack(client, admin)
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes',
                           headers=admin,
                           json={'local_part': 'info', 'quota_mb': 1024})
    assert response.status_code == 409


def test_mailbox_create_requires_stack(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'nostackbox.example.test')
    with pg_connect(dsn) as db:
        db.execute('INSERT INTO mail_domains(site_id,domain,active,dkim_selector)'
                   " VALUES(NULL,'nostackbox.example.test',true,'mail')")
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes',
                           headers=admin,
                           json={'local_part': 'info', 'quota_mb': 1024})
    assert response.status_code == 503


def test_mailbox_duplicate_is_409(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'dup.example.test')
    add_mailbox(client, admin, sub['primary_domain_id'], 'info')
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes',
                           headers=admin,
                           json={'local_part': 'info', 'quota_mb': 1024})
    assert response.status_code == 409


def test_mailbox_limit_is_enforced_from_the_plan(mail):
    client, admin, login, user, helper, dsn = mail
    make_plan(client, admin, 'onebox', max_mailboxes=1)
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'limit.example.test',
                            plan='onebox')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    add_mailbox(client, admin, sub['primary_domain_id'], 'one')
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes',
                           headers=admin,
                           json={'local_part': 'two', 'quota_mb': 1024})
    assert response.status_code == 422
    assert 'max_mailboxes' in response.text and '(1/1)' in response.text


class LimitDB:
    """Records the statements of reserve_mailbox (no PostgreSQL needed)."""

    def __init__(self, used, maximum):
        self.used, self.maximum, self.sql = used, maximum, []

    def execute(self, sql, params=()):
        self.sql.append(sql)
        self.row = ({'n': self.used} if 'count(*)' in sql
                    else {'limits': {'max_mailboxes': self.maximum}, 'addon_limits': {}})
        return self

    def fetchone(self):
        return self.row


def test_reserve_mailbox_locks_the_subscription_before_counting():
    db = LimitDB(1, 2)
    domain_mail.reserve_mailbox(db, 'sub')
    assert 'FOR NO KEY UPDATE' in db.sql[0] and 'count(*)' in db.sql[1]
    assert 'mb.active' not in db.sql[1]          # disabled boxes use a slot too
    with pytest.raises(domain_mail.HTTPException) as refused:
        domain_mail.reserve_mailbox(LimitDB(2, 2), 'sub')
    assert refused.value.status_code == 422 and '(2/2)' in refused.value.detail


def mail_domain_id(dsn, hostname):
    with pg_connect(dsn) as db:
        return db.execute('SELECT id FROM mail_domains WHERE domain=%s',
                          (hostname,)).fetchone()['id']


def test_admin_mailbox_route_enforces_the_same_limit(mail):
    client, admin, login, user, helper, dsn = mail
    make_plan(client, admin, 'twobox', max_mailboxes=2)
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'legacy.example.test', plan='twobox')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    first = add_mailbox(client, admin, sub['primary_domain_id'], 'one')
    # a disabled mailbox still holds its slot, on both routes
    assert client.patch('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes/'
                        + str(first['mailbox']['id']), headers=admin,
                        json={'active': False}).status_code == 200
    domain_id = mail_domain_id(dsn, 'legacy.example.test')
    body = {'domain_id': domain_id, 'local_part': 'two', 'quota_mb': 10}
    assert client.post('/admin/mail/mailboxes', headers=admin, json=body).status_code == 201
    helper.calls.clear()
    refused = client.post('/admin/mail/mailboxes', headers=admin,
                          json=dict(body, local_part='three'))
    assert refused.status_code == 422 and '(2/2)' in refused.text
    assert 'mailbox-set' not in helper.actions()


def test_parallel_creates_cannot_pass_the_mailbox_limit(mail):
    from concurrent.futures import ThreadPoolExecutor
    client, admin, login, user, helper, dsn = mail
    make_plan(client, admin, 'racebox', max_mailboxes=1)
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'race.example.test', plan='racebox')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])

    def create(name):
        return client.post('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes',
                           headers=admin, json={'local_part': name, 'quota_mb': 10}).status_code
    with ThreadPoolExecutor(4) as pool:
        codes = sorted(pool.map(create, ['a1', 'b2', 'c3', 'd4']))
    assert codes == [201, 422, 422, 422]


def test_mailbox_delete_helper_failure_keeps_the_row(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'keepbox.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    url = '/domains/' + sub['primary_domain_id'] + '/mail/mailboxes/' + str(box['mailbox']['id'])
    helper.fail = {'mailbox-delete'}
    assert client.request('DELETE', url, headers=admin,
                          json={'confirm': 'info'}).status_code == 503
    with pg_connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM mailboxes WHERE id=%s',
                          (box['mailbox']['id'],)).fetchone()['n'] == 1


def test_admin_alias_refuses_only_its_own_loop(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'aloop.example.test')
    domain_id = mail_domain_id(dsn, 'aloop.example.test')
    host = '@aloop.example.test'
    with pg_connect(dsn) as db:       # a loop from before the check existed
        for source, target in (('x', 'y'), ('y', 'x')):
            db.execute('INSERT INTO mail_aliases(domain_id,source_local,destination)'
                       ' VALUES(%s,%s,%s)', (domain_id, source, target + host))

    def alias(source, target, active=True):
        return client.post('/admin/mail/aliases', headers=admin, json={
            'domain_id': domain_id, 'source_local': source,
            'destination': target + host, 'active': active})
    assert alias('a', 'b').status_code == 201        # the old loop does not block
    assert alias('b', 'a').status_code == 422
    parked = alias('b', 'a', active=False)
    assert parked.status_code == 201
    url = '/admin/mail/aliases/%s' % parked.json()['alias']['id']
    assert client.patch(url, headers=admin, json={'active': True}).status_code == 422


def test_zero_mailbox_limit_blocks_the_first_mailbox(mail):
    client, admin, login, user, helper, dsn = mail
    make_plan(client, admin, 'zerobox', max_mailboxes=0)
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'zero.example.test',
                            plan='zerobox')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes',
                           headers=admin,
                           json={'local_part': 'one', 'quota_mb': 1024})
    assert response.status_code == 422


def test_mailbox_create_helper_failure_is_503_and_writes_nothing(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'boxfail.example.test')
    helper.fail = {'mailbox-set'}
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes',
                           headers=admin,
                           json={'local_part': 'info', 'quota_mb': 1024})
    assert response.status_code == 503
    with pg_connect(dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM mailboxes WHERE local_part='info'"
                          ).fetchone()['n'] == 0


def test_mailbox_patch_updates_quota_and_active(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'patchbox.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    response = client.patch('/domains/' + sub['primary_domain_id'] +
                            '/mail/mailboxes/' + str(box['mailbox']['id']),
                            headers=admin, json={'quota_mb': 2048, 'active': False})
    assert response.status_code == 200, response.text
    assert response.json()['mailbox']['quota_mb'] == 2048
    assert response.json()['mailbox']['active'] is False
    assert helper.payload('mailbox-set')['quota_mb'] == 2048


def test_mailbox_patch_wrong_domain_is_404(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'p1.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    other_owner = owner_id(client, admin, user, 'p2-owner')
    other = make_subscription(client, admin, other_owner, 'p2.example.test')
    response = client.patch('/domains/' + other['primary_domain_id'] +
                            '/mail/mailboxes/' + str(box['mailbox']['id']),
                            headers=admin, json={'quota_mb': 2048})
    assert response.status_code == 404


def test_mailbox_password_reset_returns_once_and_rotates_hash(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'reset.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    response = client.post('/domains/' + sub['primary_domain_id'] +
                           '/mail/mailboxes/' + str(box['mailbox']['id']) + '/password',
                           headers=admin, json={'password': PASSWORD})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['password'] == PASSWORD and body['one_time'] is True
    with pg_connect(dsn) as db:
        row = db.execute('SELECT password_crypt FROM mailboxes WHERE id=%s',
                         (box['mailbox']['id'],)).fetchone()
        assert row['password_crypt'] == HASH
    again = client.get('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes',
                       headers=admin).json()
    assert_no_secret(again)


def test_mailbox_password_reset_by_customer_is_allowed(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user, 'cust')
    sub = make_subscription(client, admin, owner, 'custreset.example.test')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    response = client.post('/domains/' + sub['primary_domain_id'] +
                           '/mail/mailboxes/' + str(box['mailbox']['id']) + '/password',
                           headers=login('cust'), json={})
    assert response.status_code == 200, response.text
    assert response.json()['one_time'] is True


def test_mailbox_password_reset_by_foreign_customer_is_404(mail):
    client, admin, login, user, helper, dsn = mail
    build = mailbox_setup(mail, 'pwforeign.example.test')
    sub = build[6]
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    other = owner_id(client, admin, user, 'pw-other')
    make_subscription(client, admin, other, 'pwother.example.test')
    response = client.post('/domains/' + sub['primary_domain_id'] +
                           '/mail/mailboxes/' + str(box['mailbox']['id']) + '/password',
                           headers=login('pw-other'), json={})
    assert response.status_code == 404


def test_mailbox_delete_requires_typed_confirmation(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'delconf.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    response = client.request(
        'DELETE', '/domains/' + sub['primary_domain_id'] +
        '/mail/mailboxes/' + str(box['mailbox']['id']),
        headers=admin, json={'confirm': 'wrong'})
    assert response.status_code == 422


def test_mailbox_delete_calls_helper_and_removes_row(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'delbox.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    response = client.request(
        'DELETE', '/domains/' + sub['primary_domain_id'] +
        '/mail/mailboxes/' + str(box['mailbox']['id']),
        headers=admin, json={'confirm': 'info'})
    assert response.status_code == 200, response.text
    assert helper.payload('mailbox-delete')['local_part'] == 'info'
    with pg_connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM mailboxes WHERE id=%s',
                          (box['mailbox']['id'],)).fetchone()['n'] == 0


def test_mailbox_delete_other_subscription_is_404(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'delother.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    other_owner = owner_id(client, admin, user, 'del-other-owner')
    other = make_subscription(client, admin, other_owner, 'delother2.example.test')
    response = client.request(
        'DELETE', '/domains/' + other['primary_domain_id'] +
        '/mail/mailboxes/' + str(box['mailbox']['id']),
        headers=admin, json={'confirm': 'info'})
    assert response.status_code == 404


# ---------------------------------------------------------------------- aliases
def test_alias_create_list_and_sync(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'alias.example.test')
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/aliases',
                           headers=admin,
                           json={'source_local': 'sales', 'destination': 'info@remote.test'})
    assert response.status_code == 201, response.text
    assert response.json()['alias']['address'] == 'sales@alias.example.test'
    assert 'sync-maps' in helper.actions()
    listed = client.get('/domains/' + sub['primary_domain_id'] + '/mail/aliases',
                        headers=admin).json()
    assert [item['source_local'] for item in listed['aliases']] == ['sales']
    assert_no_secret(listed)


def test_alias_create_requires_enabled_domain(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'aliasoff.example.test')
    enable_stack(client, admin)
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/aliases',
                           headers=admin,
                           json={'source_local': 'sales', 'destination': 'x@remote.test'})
    assert response.status_code == 409


def test_alias_duplicate_is_409(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'aliasdup.example.test')
    body = {'source_local': 'sales', 'destination': 'x@remote.test'}
    assert client.post('/domains/' + sub['primary_domain_id'] + '/mail/aliases',
                       headers=admin, json=body).status_code == 201
    assert client.post('/domains/' + sub['primary_domain_id'] + '/mail/aliases',
                       headers=admin, json=body).status_code == 409


def test_alias_delete_requires_confirmation_and_removes(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'aliasdel.example.test')
    created = client.post('/domains/' + sub['primary_domain_id'] + '/mail/aliases',
                          headers=admin,
                          json={'source_local': 'sales',
                                'destination': 'x@remote.test'}).json()['alias']
    wrong = client.request('DELETE', '/domains/' + sub['primary_domain_id'] +
                           '/mail/aliases/' + str(created['id']),
                           headers=admin, json={'confirm': 'nope'})
    assert wrong.status_code == 422
    good = client.request('DELETE', '/domains/' + sub['primary_domain_id'] +
                          '/mail/aliases/' + str(created['id']),
                          headers=admin, json={'confirm': 'sales'})
    assert good.status_code == 200, good.text
    with pg_connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM mail_aliases WHERE id=%s',
                          (created['id'],)).fetchone()['n'] == 0


def test_alias_sync_failure_rolls_back(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'aliassync.example.test')
    helper.fail = {'sync-maps'}
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/aliases',
                           headers=admin,
                           json={'source_local': 'sales',
                                 'destination': 'x@remote.test'})
    assert response.status_code == 503
    with pg_connect(dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM mail_aliases WHERE source_local='sales'"
                          ).fetchone()['n'] == 0


def test_alias_other_subscription_is_404(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'aliasidor.example.test')
    created = client.post('/domains/' + sub['primary_domain_id'] + '/mail/aliases',
                          headers=admin,
                          json={'source_local': 'sales',
                                'destination': 'x@remote.test'}).json()['alias']
    other_owner = owner_id(client, admin, user, 'alias-other')
    other = make_subscription(client, admin, other_owner, 'aliasidor2.example.test')
    assert client.get('/domains/' + other['primary_domain_id'] + '/mail/aliases',
                      headers=admin).json()['aliases'] == []
    response = client.request('DELETE', '/domains/' + other['primary_domain_id'] +
                              '/mail/aliases/' + str(created['id']),
                              headers=admin, json={'confirm': 'sales'})
    assert response.status_code == 404


# ------------------------------------------------------ unsupported helper fields
def test_legacy_forwarder_and_autoresponder_wrappers_work(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'supported.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    base = ('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes/' +
            str(box['mailbox']['id']))
    forward = client.post(base + '/forward', headers=admin,
                          json={'destination': 'x@remote.test'})
    assert forward.status_code in (200, 201), forward.text
    assert forward.json()['forwarder']['destinations'] == ['x@remote.test']
    responder = client.post(base + '/autoresponder', headers=admin,
                            json={'enabled': True, 'subject': 'İzinde',
                                  'body': 'Dönüşte yazarım.'})
    assert responder.status_code == 200, responder.text
    assert responder.json()['autoresponder']['enabled'] is True


def test_capabilities_reports_supported_fields(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'cap.example.test')
    body = client.get('/domains/' + sub['primary_domain_id'] +
                      '/mail/capabilities', headers=admin).json()
    assert body['forwarder'] is True and body['autoresponder'] is True
    assert body['webmail'] is True and body['spam'] is True
    assert body['dkim_rotation'] is True and body['quota_report'] is True
    assert body['create_dns'] is False


def test_forwarder_foreign_mailbox_is_404(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'fwidor.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    other_owner = owner_id(client, admin, user, 'fw-other')
    other = make_subscription(client, admin, other_owner, 'fwidor2.example.test')
    enable_domain(client, admin, other['primary_domain_id'])
    response = client.post('/domains/' + other['primary_domain_id'] +
                           '/mail/mailboxes/' + str(box['mailbox']['id']) + '/forward',
                           headers=admin, json={})
    assert response.status_code == 404


# ------------------------------------------------------------------------- DNS/DKIM
def test_dns_records_contain_all_types_and_copy_values(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'dns.example.test')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    body = client.get('/domains/' + sub['primary_domain_id'] + '/mail',
                      headers=admin).json()
    records = {row['type']: row for row in body['dns']['records']}
    assert set(records) == {'MX', 'SPF', 'DKIM', 'DMARC', 'CNAME', 'SRV'}
    assert records['MX']['value'] == 'mail.acmehost.example'
    assert records['MX']['priority'] == 10
    assert records['SPF']['value'] == 'v=spf1 mx ~all'
    assert records['DKIM']['name'] == 'mail._domainkey.dns.example.test'
    assert records['DKIM']['value'] is None
    assert records['DKIM']['copy'] is None
    assert records['DMARC']['name'] == '_dmarc.dns.example.test'
    assert records['MX']['copy'] == records['MX']['value']
    assert 'v=DMARC1' in records['DMARC']['copy']


def test_dkim_status_and_record_come_from_helper(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'dkim.example.test')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    helper.dkim['dkim.example.test'] = {'selector': 'mail', 'public_key': 'PUBKEY'}
    body = client.get('/domains/' + sub['primary_domain_id'] + '/mail',
                      headers=admin).json()
    assert body['dkim']['present'] is True
    assert body['dkim']['public_key'] == 'PUBKEY'
    assert body['dkim']['record'] == 'v=DKIM1; k=rsa; p=PUBKEY'
    dkim_row = next(row for row in body['dns']['records'] if row['type'] == 'DKIM')
    assert dkim_row['value'] == 'v=DKIM1; k=rsa; p=PUBKEY'
    assert dkim_row['generated'] is True


def test_status_tolerates_helper_failure_and_hides_usage(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'helperdown.example.test')
    helper.fail = {'status'}
    response = client.get('/domains/' + sub['primary_domain_id'] + '/mail',
                          headers=admin)
    assert response.status_code == 200
    body = response.json()
    assert body['helper']['available'] is False
    assert body['dkim']['present'] is False
    assert body['quota']['used_mb'] is None
    assert body['stack']['desired'] is False


def test_status_reports_stack_and_mode(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'stackstatus.example.test')
    body = client.get('/domains/' + sub['primary_domain_id'] + '/mail',
                      headers=admin).json()
    assert body['mode'] == 'dev'
    assert body['stack'] == {'desired': False, 'actual': 'unknown',
                             'healthy': False, 'detail': 'Posta yığını kapalı',
                             'services': {'postfix': 'active',
                                          'dovecot': 'active',
                                          'opendkim': 'active'}}
    assert 'Geliştirme modu' in body['dns']['guidance']


def test_status_counts_quota_and_percent(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'counts.example.test')
    first = add_mailbox(client, admin, sub['primary_domain_id'], 'one',
                        quota_mb=1024)['mailbox']
    add_mailbox(client, admin, sub['primary_domain_id'], 'two', quota_mb=2048)
    client.post('/domains/' + sub['primary_domain_id'] + '/mail/aliases',
                headers=admin,
                json={'source_local': 'sales', 'destination': 'x@remote.test'})
    helper.mailboxes['one@counts.example.test'] = {'used_mb': 512}
    body = client.get('/domains/' + sub['primary_domain_id'] + '/mail',
                      headers=admin).json()
    assert body['counts'] == {'mailboxes': 2, 'active_mailboxes': 2,
                              'aliases': 1, 'active_aliases': 1,
                              'forwarders': 0, 'autoresponders': 0}
    assert body['quota']['allocated_mb'] == 3072
    assert body['quota']['used_mb'] == 512
    one = next(item for item in body['mailboxes'] if item['id'] == first['id'])
    assert one['used_mb'] == 512 and one['percent'] == 50


def test_status_never_exposes_password_hash(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'secret.example.test')
    add_mailbox(client, admin, sub['primary_domain_id'])
    body = client.get('/domains/' + sub['primary_domain_id'] + '/mail',
                      headers=admin).json()
    assert_no_secret(body)


# ------------------------------------------------------------------------ RBAC
def test_customer_reads_but_cannot_manage(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user, 'rbac-cust')
    sub = make_subscription(client, admin, owner, 'rbac.example.test')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    headers = login('rbac-cust')
    body = client.get('/domains/' + sub['primary_domain_id'] + '/mail',
                      headers=headers).json()
    assert body['permissions'] == {'manage': False, 'reset_password': True}
    assert client.post('/domains/' + sub['primary_domain_id'] + '/mail/enable',
                       headers=headers, json={}).status_code == 403
    assert client.post('/domains/' + sub['primary_domain_id'] + '/mail/disable',
                       headers=headers,
                       json={'confirm': 'rbac.example.test'}).status_code == 403
    assert client.post('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes',
                       headers=headers,
                       json={'local_part': 'other', 'quota_mb': 1024}
                       ).status_code == 403


def test_reseller_manages_own_customer_domain(mail):
    client, admin, login, user, helper, dsn = mail
    reseller = user('rbac-res', 'reseller')
    owner = owner_id(client, admin, user, 'rbac-c2', reseller=reseller['id'])
    sub = make_subscription(client, admin, owner, 'rbac-res.example.test')
    headers = login('rbac-res')
    enable_stack(client, admin)
    assert client.post('/domains/' + sub['primary_domain_id'] + '/mail/enable',
                       headers=headers, json={}).status_code == 200
    assert add_mailbox(client, headers, sub['primary_domain_id'])['one_time'] is True


def test_reseller_cannot_enable_foreign_domain(mail):
    client, admin, login, user, helper, dsn = mail
    r1 = user('foreign-r1', 'reseller')
    r2 = user('foreign-r2', 'reseller')
    owner = owner_id(client, admin, user, 'foreign-c', reseller=r1['id'])
    sub = make_subscription(client, admin, owner, 'foreign.example.test')
    enable_stack(client, admin)
    assert client.post('/domains/' + sub['primary_domain_id'] + '/mail/enable',
                       headers=login('foreign-r2'), json={}).status_code == 404


# ----------------------------------------------------------------------- audit
def test_mailbox_password_audit_has_no_secret(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'audit.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    client.post('/domains/' + sub['primary_domain_id'] +
                '/mail/mailboxes/' + str(box['mailbox']['id']) + '/password',
                headers=admin, json={'password': PASSWORD})
    with pg_connect(dsn) as db:
        rows = db.execute("SELECT detail FROM mail_events WHERE event='mailbox-password'"
                          ).fetchall()
    assert rows
    encoded = json.dumps([row['detail'] for row in rows])
    assert PASSWORD not in encoded and 'SHA512' not in encoded


def test_alias_collection_delete_accepts_id_in_body(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'aliascoll.example.test')
    created = client.post('/domains/' + sub['primary_domain_id'] + '/mail/aliases',
                          headers=admin,
                          json={'source_local': 'info',
                                'destination': 'x@remote.test'}).json()['alias']
    response = client.request('DELETE', '/domains/' + sub['primary_domain_id'] +
                              '/mail/aliases', headers=admin,
                              json={'id': created['id'], 'confirm': 'info'})
    assert response.status_code == 200, response.text
    with pg_connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM mail_aliases WHERE id=%s',
                          (created['id'],)).fetchone()['n'] == 0


def test_enable_accepts_an_empty_body(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user)
    sub = make_subscription(client, admin, owner, 'nobody.example.test')
    enable_stack(client, admin)
    response = client.post('/domains/' + sub['primary_domain_id'] + '/mail/enable',
                           headers=admin)
    assert response.status_code == 200, response.text


# ----------------------------------------------------- subscription summary
def test_subscription_mail_summary(mail, tmp_path, monkeypatch):
    import json as _json
    import mail_domain_api
    client, admin, login, user, helper, dsn = mail
    r1 = user('sum-res', 'reseller')
    user('sum-other', 'reseller')
    owner = owner_id(client, admin, user, 'sum-c1', reseller=r1['id'])
    sub = make_subscription(client, admin, owner, 'summary.example.test')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    add_mailbox(client, admin, sub['primary_domain_id'], local='info')
    base = '/domains/' + sub['primary_domain_id'] + '/mail'
    assert client.post(base + '/forwarders', headers=admin, json={
        'source_local': 'info', 'destinations': ['dest@example.org'],
        'keep_copy': True}).status_code == 201
    snap = tmp_path / 'mail-limit.json'
    site_user = 'ks' + str(sub['site_id']).replace('-', '')[:18] if sub.get('site_id') else 'ksnone'
    snap.write_text(_json.dumps({'enabled': True, 'ok': True, 'per_hour': 100, 'burst': 100,
                                 'sasl_per_hour': 200, 'collected_at': 1,
                                 'quarantine': {site_user: {'count': 3, 'oldest': 5},
                                                'ksforeign000000000': {'count': 9, 'oldest': 1}}}))
    monkeypatch.setattr(mail_domain_api, 'MAIL_LIMIT_SNAPSHOT', str(snap))
    data = client.get('/subscriptions/' + sub['id'] + '/mail', headers=login('sum-res'))
    assert data.status_code == 200, data.text
    body = data.json()
    domain = body['domains'][0]
    assert domain['hostname'] == 'summary.example.test' and domain['mail_state'] == 'on'
    box = domain['mailboxes'][0]
    assert box['email'] == 'info@summary.example.test'
    assert box['forwards_to'] == ['dest@example.org']
    assert body['client']['imap_port'] == 993 and body['client']['smtp_port'] == 587
    out = body['outgoing']
    assert out['available'] and out['per_hour'] == 100 and out['sasl_per_hour'] == 200
    # only this subscription's site users are reported
    assert 'ksforeign000000000' not in out['quarantine']
    assert_no_secret(body)
    assert client.get('/subscriptions/' + sub['id'] + '/mail',
                      headers=login('sum-other')).status_code == 404
    assert client.get('/subscriptions/not-a-uuid/mail', headers=admin).status_code == 404
    monkeypatch.setattr(mail_domain_api, 'MAIL_LIMIT_SNAPSHOT', str(tmp_path / 'missing.json'))
    assert client.get('/subscriptions/' + sub['id'] + '/mail',
                      headers=admin).json()['outgoing'] == {'available': False,
                                                            'subscription_per_hour': None}


def test_subscription_mail_limit_and_quarantine_actions(mail):
    client, admin, login, user, helper, dsn = mail
    r1 = user('mq-res', 'reseller')
    owner = owner_id(client, admin, user, 'mq-c1', reseller=r1['id'])
    sub = make_subscription(client, admin, owner, 'mq.example.test')
    calls = []
    client.app.state.mail_limit_runner = lambda *a: calls.append(a) or {'status': 'ok', 'count': 2}
    base = '/subscriptions/' + sub['id'] + '/mail'
    assert client.put(base + '/limit', headers=login('mq-res'), json={'per_hour': 500}).status_code == 403
    ok = client.put(base + '/limit', headers=admin, json={'per_hour': 500})
    assert ok.status_code == 200 and ok.json()['applied'] and calls[-1] == ('apply',)
    with pg_connect(dsn) as db:
        assert db.execute('SELECT mail_per_hour FROM subscriptions WHERE id=%s',
                          (sub['id'],)).fetchone()['mail_per_hour'] == 500
    assert client.put(base + '/limit', headers=admin, json={'per_hour': 0}).status_code == 422
    assert client.put(base + '/limit', headers=admin, json={'per_hour': None}).json()['per_hour'] is None
    with pg_connect(dsn) as db:
        site = db.execute('SELECT id FROM sites WHERE subscription_id=%s', (sub['id'],)).fetchone()
    if site:
        su = 'ks' + str(site['id']).replace('-', '')[:18]
        rel = client.post(base + '/quarantine/' + su + '/release', headers=login('mq-res'))
        assert rel.status_code == 200 and rel.json()['count'] == 2
        assert calls[-1] == ('release', '--user', su)
    # foreign site users and odd actions never reach the helper
    n = len(calls)
    assert client.post(base + '/quarantine/ks' + '0' * 18 + '/purge', headers=admin).status_code == 404
    assert client.post(base + '/quarantine/root/purge', headers=admin).status_code == 404
    assert client.post(base + '/quarantine/ks' + '0' * 18 + '/delete', headers=admin).status_code == 404
    assert len(calls) == n
