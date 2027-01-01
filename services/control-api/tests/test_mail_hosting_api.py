"""Mail hosting API: scoping, validation, helper contract, secrets, 409/503."""
import json
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

import mail_hosting_api as hosting
from app import create_app
from database import connect
from test_identity import auth  # noqa: F401  (shared fixture)

HASH = '{SHA512-CRYPT}$6$' + 'a' * 16 + '$' + 'b' * 86
PASSWORD = 'CorrectHorseBattery'


class FakeHelper:
    def __init__(self, fail=(), status_extra=None):
        self.calls = []
        self.fail = set(fail)
        self.status_extra = status_extra or {}

    def __call__(self, action, payload):
        if action in self.fail:
            raise RuntimeError('helper exploded: do-not-leak')
        self.calls.append((action, payload))
        if action == 'status':
            data = {
                'services': {'postfix': {'actual': 'active'},
                             'dovecot': {'actual': 'active'},
                             'opendkim': {'actual': 'active'}},
                'disk': {'used_mb': 7},
            }
            data.update(self.status_extra)
            return data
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
        return next(payload for name, payload in self.calls if name == action)


def fake_hash(password):
    assert password
    return HASH


def client_for(dsn, helper=None, hasher=None):
    return TestClient(create_app(
        dsn=dsn, runner=lambda *a: {'ok': True},
        mail_helper=helper or FakeHelper(), mail_hasher=hasher or fake_hash))


def seed_site(dsn, owner_id=None, domain=None):
    site_id, name = str(uuid4()), domain or uuid4().hex[:8] + '.example.test'
    with connect(dsn) as db:
        db.execute(
            "INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,kind,"
            "profile,state) VALUES(%s,%s,'docker',%s,128,500,'node','micro','ready')",
            (site_id, name, owner_id))
    return site_id, name


def make_reseller(client, admin, user, name):
    reseller = user(name, 'reseller')
    assert client.put('/resellers/' + reseller['id'] + '/quota', headers=admin,
                      json={'max_customers': 4, 'max_sites': 4, 'ram_mb': 512,
                            'cpu_millis': 1000}).status_code == 200
    return reseller


def enable(client, headers, helper=None):
    response = client.post('/admin/mail/services/stack', headers=headers,
                           json={'on': True, 'confirm': 'etkinleştir'})
    assert response.status_code == 200, response.text
    return helper


def create_domain(client, headers, domain='mail.example.test', **extra):
    response = client.post('/admin/mail/domains', headers=headers,
                           json={'domain': domain, **extra})
    assert response.status_code == 201, response.text
    return response.json()


def create_mailbox(client, headers, domain_id, local='info', **extra):
    response = client.post('/admin/mail/mailboxes', headers=headers,
                           json={'domain_id': domain_id, 'local_part': local, **extra})
    assert response.status_code == 201, response.text
    return response.json()


# ---------------------------------------------------------------- authentication
def test_status_requires_authentication(auth):
    _, _, _, _, _, dsn = auth
    with client_for(dsn) as client:
        assert client.get('/admin/mail/status').status_code == 401
        assert client.get('/admin/mail/hosting/settings').status_code == 401
        assert client.get('/admin/mail/domains').status_code == 401


def test_superadmin_endpoints_reject_customers(auth):
    client, admin, login, user, password, dsn = auth
    reseller = make_reseller(client, admin, user, 'host-r1')
    user('host-c1', 'customer', reseller['id'])
    headers = login('host-c1')
    with client_for(dsn) as mail:
        for path in ('/admin/mail/status', '/admin/mail/hosting/settings',
                     '/admin/mail/usage'):
            assert mail.get(path, headers=headers).status_code == 403
        assert mail.put('/admin/mail/hosting/settings', headers=headers,
                        json={'mode': 'dev', 'bind_address': '127.0.0.1',
                              'hostname': 'mail.example.test'}).status_code == 403
        assert mail.post('/admin/mail/services/stack', headers=headers,
                         json={'on': True, 'confirm': 'etkinleştir'}).status_code == 403


# --------------------------------------------------------------------- settings
def test_settings_seed_and_get(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        body = mail.get('/admin/mail/hosting/settings', headers=admin).json()['settings']
        assert body['mode'] == 'dev'
        assert body['bind_address'] == '127.0.0.1'
        assert body['relayhost'] == 'mail.acmehost.example'
        assert body['relay_port'] == 587
        assert body['relay_tls'] == 'starttls'


def test_settings_dev_requires_loopback_bind(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        response = mail.put('/admin/mail/hosting/settings', headers=admin, json={
            'mode': 'dev', 'bind_address': '0.0.0.0',
            'hostname': 'mail.example.test'})
        assert response.status_code == 422


def test_settings_public_requires_typed_confirmation(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        response = mail.put('/admin/mail/hosting/settings', headers=admin, json={
            'mode': 'public', 'bind_address': '10.0.0.5',
            'hostname': 'mail.example.test'})
        assert response.status_code == 422


def test_settings_public_switch_is_idempotent(auth):
    _, admin, _, _, _, dsn = auth
    body = {'mode': 'public', 'bind_address': '10.0.0.5',
            'hostname': 'mail.example.test', 'confirm': 'public'}
    with client_for(dsn) as mail:
        first = mail.put('/admin/mail/hosting/settings', headers=admin, json=body)
        second = mail.put('/admin/mail/hosting/settings', headers=admin, json=body)
        assert first.status_code == second.status_code == 200
        assert second.json()['settings']['mode'] == 'public'
        with connect(dsn) as db:
            assert db.execute('SELECT count(*) AS n FROM mail_hosting_settings'
                              ).fetchone()['n'] == 1
            assert db.execute("SELECT count(*) AS n FROM mail_events"
                              " WHERE event='settings'").fetchone()['n'] == 2


def test_settings_applies_config_when_stack_is_on(auth):
    _, admin, _, _, _, dsn = auth
    helper = FakeHelper()
    with client_for(dsn, helper) as mail:
        enable(mail, admin, helper)
        helper.calls.clear()
        response = mail.put('/admin/mail/hosting/settings', headers=admin, json={
            'mode': 'dev', 'bind_address': '127.0.0.1',
            'hostname': 'mx.example.test', 'relayhost': 'relay.example.test',
            'relay_port': 465, 'relay_tls': 'ssl',
            'message_size_limit_mb': 40, 'max_connections': 80})
        assert response.status_code == 200
        payload = helper.payload('apply-config')
        assert payload['hostname'] == 'mx.example.test'
        assert payload['relay_tls'] == 'ssl'
        assert payload['max_connections'] == 80


def test_settings_rejects_invalid_bind_and_port(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        bad_bind = mail.put('/admin/mail/hosting/settings', headers=admin, json={
            'mode': 'dev', 'bind_address': 'not-an-ip',
            'hostname': 'mail.example.test'})
        bad_port = mail.put('/admin/mail/hosting/settings', headers=admin, json={
            'mode': 'dev', 'bind_address': '127.0.0.1',
            'hostname': 'mail.example.test', 'relay_port': 99999})
        assert bad_bind.status_code == 422
        assert bad_port.status_code == 422


# --------------------------------------------------------------------- services
def test_status_reports_services_and_stack_health(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        body = mail.get('/admin/mail/status', headers=admin).json()
        assert body['mode'] == 'dev'
        assert [item['service'] for item in body['services']] == [
            'stack', 'postfix', 'dovecot', 'opendkim']
        assert body['stack']['healthy'] is False
        assert body['helper']['available'] is True


def test_status_survives_helper_failure(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn, FakeHelper(fail={'status'})) as mail:
        body = mail.get('/admin/mail/status', headers=admin).json()
        assert body['helper']['available'] is False
        assert body['stack']['healthy'] is False


def test_unknown_service_is_404(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        assert mail.post('/admin/mail/services/nginx', headers=admin,
                         json={'on': True, 'confirm': 'etkinleştir'}).status_code == 404


def test_enabling_requires_typed_confirmation(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        response = mail.post('/admin/mail/services/stack', headers=admin,
                             json={'on': True, 'confirm': 'evet'})
        assert response.status_code == 422


def test_sub_service_requires_the_stack(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        response = mail.post('/admin/mail/services/postfix', headers=admin,
                             json={'on': True, 'confirm': 'etkinleştir'})
        assert response.status_code == 409


def test_stack_enable_applies_config_and_syncs_maps(auth):
    _, admin, _, _, _, dsn = auth
    helper = FakeHelper()
    with client_for(dsn, helper) as mail:
        enable(mail, admin, helper)
        assert helper.actions()[:3] == ['service-state', 'apply-config', 'sync-maps']
        assert helper.payload('sync-maps') == {
            'domains': [], 'mailboxes': [], 'aliases': []}
        status = mail.get('/admin/mail/status', headers=admin).json()
        assert status['stack']['desired'] is True
        assert status['stack']['healthy'] is True
        assert all(item['desired'] for item in status['services'])


def test_stack_disable_marks_everything_off(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        response = mail.post('/admin/mail/services/stack', headers=admin,
                             json={'on': False, 'confirm': ''})
        assert response.status_code == 200
        status = mail.get('/admin/mail/status', headers=admin).json()
        assert status['stack']['desired'] is False
        with connect(dsn) as db:
            rows = db.execute('SELECT desired,actual FROM mail_service_state').fetchall()
        assert {(row['desired'], row['actual']) for row in rows} == {(False, 'inactive')}


def test_sub_service_can_be_enabled_after_stack(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        response = mail.post('/admin/mail/services/dovecot', headers=admin,
                             json={'on': True, 'confirm': 'etkinleştir'})
        assert response.status_code == 200
        with connect(dsn) as db:
            row = db.execute("SELECT desired,actual FROM mail_service_state"
                             " WHERE service='dovecot'").fetchone()
            assert (row['desired'], row['actual']) == (True, 'active')


def test_helper_failure_keeps_previous_desired_and_records_error(auth):
    _, admin, _, _, _, dsn = auth
    helper = FakeHelper(fail={'service-state'})
    with client_for(dsn, helper) as mail:
        response = mail.post('/admin/mail/services/stack', headers=admin,
                             json={'on': True, 'confirm': 'etkinleştir'})
        assert response.status_code == 503
        assert 'do-not-leak' not in response.text
        with connect(dsn) as db:
            row = db.execute("SELECT desired,last_error FROM mail_service_state"
                             " WHERE service='stack'").fetchone()
            # The helper rolled back; the API must not claim the stack is on.
            assert row['desired'] is False and row['last_error']
            event = db.execute("SELECT detail FROM mail_events"
                               " WHERE event='service'").fetchone()
            assert event and event['detail']['error'] is True


def test_stack_enable_copies_helper_results_not_hardcoded_active(auth):
    _, admin, _, _, _, dsn = auth

    class DegradedHelper(FakeHelper):
        def __call__(self, action, payload):
            if action == 'service-state':
                self.calls.append((action, payload))
                return {'status': 'degraded',
                        'actual': 'inactive',
                        'error': 'dovecot: failed to start',
                        'results': {
                            'postfix': {'desired': False, 'actual': 'inactive',
                                        'error': 'dovecot: failed to start'},
                            'dovecot': {'desired': False, 'actual': 'failed',
                                        'error': 'dovecot: failed to start'},
                            'opendkim': {'desired': False, 'actual': 'inactive',
                                         'error': 'dovecot: failed to start'}}}
            return super().__call__(action, payload)

    helper = DegradedHelper()
    with client_for(dsn, helper) as mail:
        response = mail.post('/admin/mail/services/stack', headers=admin,
                             json={'on': True, 'confirm': 'etkinleştir'})
        assert response.status_code == 503
        with connect(dsn) as db:
            rows = {row['service']: row for row in db.execute(
                'SELECT service,desired,actual,last_error FROM mail_service_state')}
        assert rows['stack']['desired'] is False
        assert rows['dovecot']['actual'] == 'failed'
        assert all(rows[name]['desired'] is False
                   for name in ('postfix', 'dovecot', 'opendkim'))
        assert rows['dovecot']['last_error']


def test_usage_counts_and_quota_sum(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        domain = create_domain(mail, admin)
        create_mailbox(mail, admin, domain['id'], quota_mb=512)
        create_mailbox(mail, admin, domain['id'], local='sales', quota_mb=256)
        body = mail.get('/admin/mail/usage', headers=admin).json()
        assert body['domains']['total'] == 1
        assert body['mailboxes']['total'] == 2
        assert body['mailboxes']['quota_mb'] == 768
        assert body['disk']['used_mb'] == 7


# ---------------------------------------------------------------------- domains
def test_domain_write_is_503_when_stack_is_off(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        response = mail.post('/admin/mail/domains', headers=admin,
                             json={'domain': 'off.example.test'})
        assert response.status_code == 503


def test_superadmin_creates_domain_and_audits(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        body = create_domain(mail, admin, 'Mail.Example.Test.')
        assert body['domain'] == 'mail.example.test'
        assert body['dkim_selector'] == 'mail'
        assert body['active'] is True
        with connect(dsn) as db:
            assert db.execute("SELECT count(*) AS n FROM mail_events"
                              " WHERE event='domain-create'").fetchone()['n'] == 1


def test_duplicate_domain_is_409(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        create_domain(mail, admin, 'dup.example.test')
        response = mail.post('/admin/mail/domains', headers=admin,
                             json={'domain': 'dup.example.test'})
        assert response.status_code == 409


@pytest.mark.parametrize('domain', ['bad space.test', '-lead.test', 'no-dot'])
def test_invalid_domain_is_422(auth, domain):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        response = mail.post('/admin/mail/domains', headers=admin,
                             json={'domain': domain})
        assert response.status_code == 422


def test_reseller_creates_own_customer_site_domain(auth):
    client, admin, login, user, password, dsn = auth
    reseller = make_reseller(client, admin, user, 'scope-r1')
    customer = user('scope-c1', 'customer', reseller['id'])
    site_id, site_domain = seed_site(dsn, customer['id'], 'owned.example.test')
    with client_for(dsn) as mail:
        enable(mail, admin)
        headers = login('scope-r1')
        body = create_domain(mail, headers, site_domain, site_id=site_id)
        assert body['site_id'] == site_id
        listed = mail.get('/admin/mail/domains', headers=headers).json()['domains']
        assert [item['domain'] for item in listed] == [site_domain]


def test_reseller_cannot_use_another_resellers_site(auth):
    client, admin, login, user, password, dsn = auth
    reseller = make_reseller(client, admin, user, 'scope-r2')
    other = make_reseller(client, admin, user, 'scope-r3')
    customer = user('scope-c3', 'customer', other['id'])
    site_id, site_domain = seed_site(dsn, customer['id'], 'foreign.example.test')
    with client_for(dsn) as mail:
        enable(mail, admin)
        response = mail.post('/admin/mail/domains', headers=login('scope-r2'),
                             json={'domain': site_domain, 'site_id': site_id})
        assert response.status_code == 404


def test_reseller_cannot_claim_unowned_domain(auth):
    client, admin, login, user, password, dsn = auth
    reseller = make_reseller(client, admin, user, 'scope-r4')
    customer = user('scope-c4', 'customer', reseller['id'])
    site_id, _ = seed_site(dsn, customer['id'], 'owned2.example.test')
    with client_for(dsn) as mail:
        enable(mail, admin)
        response = mail.post('/admin/mail/domains', headers=login('scope-r4'),
                             json={'domain': 'stolen.example.test', 'site_id': site_id})
        assert response.status_code == 422


def test_customer_domain_writes_are_403_and_reads_scoped(auth):
    client, admin, login, user, password, dsn = auth
    reseller = make_reseller(client, admin, user, 'scope-r5')
    customer = user('scope-c5', 'customer', reseller['id'])
    stranger = user('scope-c6', 'customer', reseller['id'])
    site_id, site_domain = seed_site(dsn, customer['id'], 'mine.example.test')
    with client_for(dsn) as mail:
        enable(mail, admin)
        create_domain(mail, admin, site_domain, site_id=site_id)
        headers = login('scope-c5')
        assert mail.post('/admin/mail/domains', headers=headers,
                         json={'domain': 'x.example.test'}).status_code == 403
        assert [item['domain'] for item in
                mail.get('/admin/mail/domains', headers=headers).json()['domains']] == [
                    site_domain]
        assert mail.get('/admin/mail/domains',
                        headers=login('scope-c6')).json()['domains'] == []


def test_patch_domain_updates_selector_and_is_noop_when_unchanged(auth):
    _, admin, _, _, _, dsn = auth
    helper = FakeHelper()
    with client_for(dsn, helper) as mail:
        enable(mail, admin, helper)
        domain = create_domain(mail, admin)
        before = len(helper.calls)
        noop = mail.patch('/admin/mail/domains/' + str(domain['id']), headers=admin,
                          json={})
        assert noop.status_code == 200 and len(helper.calls) == before
        changed = mail.patch('/admin/mail/domains/' + str(domain['id']), headers=admin,
                             json={'dkim_selector': 'mx', 'active': False})
        assert changed.status_code == 200
        assert changed.json()['dkim_selector'] == 'mx'
        assert changed.json()['active'] is False
        applies = [payload for action, payload in helper.calls
                   if action == 'domain-apply']
        assert applies[-1]['dkim_selector'] == 'mx'


def test_domain_delete_requires_matching_confirm(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        domain = create_domain(mail, admin, 'del.example.test')
        bad = mail.request('DELETE', '/admin/mail/domains/' + str(domain['id']),
                           headers=admin, json={'confirm': 'wrong.test'})
        assert bad.status_code == 422
        good = mail.request('DELETE', '/admin/mail/domains/' + str(domain['id']),
                            headers=admin, json={'confirm': 'del.example.test'})
        assert good.status_code == 200
        assert mail.get('/admin/mail/domains', headers=admin).json()['domains'] == []


def test_domain_delete_asks_helper_to_purge_dkim(auth):
    _, admin, _, _, _, dsn = auth
    helper = FakeHelper()
    with client_for(dsn, helper) as mail:
        enable(mail, admin, helper)
        domain = create_domain(mail, admin, 'purge.example.test')
        response = mail.request('DELETE', '/admin/mail/domains/' + str(domain['id']),
                                headers=admin, json={'confirm': 'purge.example.test'})
        assert response.status_code == 200
        assert helper.payload('domain-delete') == {
            'domain': 'purge.example.test', 'purge': True}


def test_domain_delete_cascades_rows(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        domain = create_domain(mail, admin, 'cascade2.example.test')
        create_mailbox(mail, admin, domain['id'])
        mail.post('/admin/mail/aliases', headers=admin,
                  json={'domain_id': domain['id'], 'source_local': 'sales',
                        'destination': 'info@example.test'})
        mail.request('DELETE', '/admin/mail/domains/' + str(domain['id']),
                     headers=admin, json={'confirm': 'cascade2.example.test'})
        with connect(dsn) as db:
            assert db.execute('SELECT count(*) AS n FROM mailboxes').fetchone()['n'] == 0
            assert db.execute('SELECT count(*) AS n FROM mail_aliases').fetchone()['n'] == 0


# --------------------------------------------------------------------- mailboxes
def test_mailbox_password_is_returned_once_and_stored_as_hash(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        domain = create_domain(mail, admin)
        body = mail.post('/admin/mail/mailboxes', headers=admin, json={
            'domain_id': domain['id'], 'local_part': 'Info',
            'quota_mb': 512, 'password': PASSWORD}).json()
        assert body['email'] == 'info@mail.example.test'
        assert body['password'] == PASSWORD and body['one_time'] is True
        with connect(dsn) as db:
            stored = db.execute('SELECT password_crypt FROM mailboxes').fetchone()
            assert stored['password_crypt'] == HASH
            assert PASSWORD not in stored['password_crypt']
        listed = mail.get('/admin/mail/domains', headers=admin).text
        assert PASSWORD not in listed and 'password_crypt' not in listed
        assert '$6$' not in listed


def test_mailbox_generated_password_when_omitted(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        domain = create_domain(mail, admin)
        body = create_mailbox(mail, admin, domain['id'])
        assert body['password'] and len(body['password']) >= 12
        assert body['one_time'] is True


def test_mailbox_helper_receives_hash_not_plaintext(auth):
    _, admin, _, _, _, dsn = auth
    helper = FakeHelper()
    with client_for(dsn, helper) as mail:
        enable(mail, admin, helper)
        domain = create_domain(mail, admin)
        helper.calls.clear()
        create_mailbox(mail, admin, domain['id'], password=PASSWORD)
        payload = helper.payload('mailbox-set')
        assert payload['password_crypt'] == HASH
        assert PASSWORD not in json.dumps(payload)


def test_mailbox_duplicate_and_invalid_local(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        domain = create_domain(mail, admin)
        create_mailbox(mail, admin, domain['id'])
        assert mail.post('/admin/mail/mailboxes', headers=admin, json={
            'domain_id': domain['id'], 'local_part': 'info'}).status_code == 409
        assert mail.post('/admin/mail/mailboxes', headers=admin, json={
            'domain_id': domain['id'], 'local_part': 'Bad Local'}).status_code == 422


def test_mailbox_quota_bounds(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        domain = create_domain(mail, admin)
        too_big = mail.post('/admin/mail/mailboxes', headers=admin, json={
            'domain_id': domain['id'], 'local_part': 'big', 'quota_mb': 102401})
        negative = mail.post('/admin/mail/mailboxes', headers=admin, json={
            'domain_id': domain['id'], 'local_part': 'neg', 'quota_mb': -1})
        assert too_big.status_code == 422 and negative.status_code == 422


def test_mailbox_password_reset_returns_once(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        domain = create_domain(mail, admin)
        mailbox = create_mailbox(mail, admin, domain['id'])['mailbox']
        response = mail.post('/admin/mail/mailboxes/%s/password' % mailbox['id'],
                             headers=admin, json={'password': 'AnotherStrongPass9'})
        assert response.status_code == 200
        assert response.json()['password'] == 'AnotherStrongPass9'
        assert mail.get('/admin/mail/domains', headers=admin).text.count(
            'AnotherStrongPass9') == 0


def test_mailbox_patch_updates_quota_and_active(auth):
    _, admin, _, _, _, dsn = auth
    helper = FakeHelper()
    with client_for(dsn, helper) as mail:
        enable(mail, admin, helper)
        domain = create_domain(mail, admin)
        mailbox = create_mailbox(mail, admin, domain['id'])['mailbox']
        helper.calls.clear()
        response = mail.patch('/admin/mail/mailboxes/%s' % mailbox['id'], headers=admin,
                              json={'quota_mb': 2048, 'active': False})
        assert response.status_code == 200
        assert response.json()['mailbox']['quota_mb'] == 2048
        assert response.json()['mailbox']['active'] is False
        assert helper.payload('mailbox-set')['quota_mb'] == 2048


def test_mailbox_delete_requires_local_part_confirm(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        domain = create_domain(mail, admin)
        mailbox = create_mailbox(mail, admin, domain['id'], local='remove')['mailbox']
        url = '/admin/mail/mailboxes/%s' % mailbox['id']
        assert mail.request('DELETE', url, headers=admin,
                            json={'confirm': 'info'}).status_code == 422
        response = mail.request('DELETE', url, headers=admin,
                                json={'confirm': 'remove'})
        assert response.status_code == 200
        with connect(dsn) as db:
            assert db.execute('SELECT count(*) AS n FROM mailboxes'
                              ).fetchone()['n'] == 0


# ------------------------------------------------------------------------ aliases
def test_alias_create_list_and_sync(auth):
    _, admin, _, _, _, dsn = auth
    helper = FakeHelper()
    with client_for(dsn, helper) as mail:
        enable(mail, admin, helper)
        domain = create_domain(mail, admin)
        helper.calls.clear()
        response = mail.post('/admin/mail/aliases', headers=admin, json={
            'domain_id': domain['id'], 'source_local': 'Sales',
            'destination': 'Info@Example.Test'})
        assert response.status_code == 201
        alias = response.json()['alias']
        assert (alias['source_local'], alias['destination']) == (
            'sales', 'info@example.test')
        payload = helper.payload('sync-maps')
        assert payload['aliases'][0]['destination'] == 'info@example.test'
        listed = mail.get('/admin/mail/aliases', headers=admin).json()['aliases']
        assert len(listed) == 1


def test_alias_validation_and_duplicate(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        domain = create_domain(mail, admin)
        assert mail.post('/admin/mail/aliases', headers=admin, json={
            'domain_id': domain['id'], 'source_local': 'sales',
            'destination': 'not-an-address'}).status_code == 422
        assert mail.post('/admin/mail/aliases', headers=admin, json={
            'domain_id': domain['id'], 'source_local': 'self',
            'destination': 'self@mail.example.test'}).status_code == 422
        body = {'domain_id': domain['id'], 'source_local': 'dup',
                'destination': 'info@example.test'}
        assert mail.post('/admin/mail/aliases', headers=admin, json=body).status_code == 201
        assert mail.post('/admin/mail/aliases', headers=admin, json=body).status_code == 409


def test_alias_toggle_and_delete_confirm(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        domain = create_domain(mail, admin)
        alias = mail.post('/admin/mail/aliases', headers=admin, json={
            'domain_id': domain['id'], 'source_local': 'ops',
            'destination': 'info@example.test'}).json()['alias']
        url = '/admin/mail/aliases/%s' % alias['id']
        assert mail.patch(url, headers=admin,
                          json={'active': False}).status_code == 200
        assert mail.request('DELETE', url, headers=admin,
                            json={'confirm': 'wrong'}).status_code == 422
        assert mail.request('DELETE', url, headers=admin,
                            json={'confirm': 'ops'}).status_code == 200


# ---------------------------------------------------------------------- DKIM/DNS
def test_dkim_generate_returns_record_and_audits(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        enable(mail, admin)
        domain = create_domain(mail, admin, 'dkim.example.test')
        response = mail.post('/admin/mail/domains/%s/dkim' % domain['id'],
                             headers=admin)
        assert response.status_code == 200
        body = response.json()
        assert body['dns_name'] == 'mail._domainkey.dkim.example.test'
        assert body['record'].startswith('v=DKIM1; k=rsa; p=')
        with connect(dsn) as db:
            assert db.execute("SELECT count(*) AS n FROM mail_events"
                              " WHERE event='dkim'").fetchone()['n'] == 1


def test_dns_records_include_mx_spf_dkim_dmarc(auth):
    _, admin, _, _, _, dsn = auth
    helper = FakeHelper(status_extra={
        'dkim': {'mail.example.test': {'public_key': 'MIIBKEY'}}})
    with client_for(dsn, helper) as mail:
        enable(mail, admin, helper)
        create_domain(mail, admin, 'mail.example.test')
        body = mail.get('/admin/mail/dns/mail.example.test', headers=admin).json()
        records = {item['type']: item for item in body['records']}
        assert records['MX']['value'] == 'mail.acmehost.example'
        assert records['MX']['priority'] == 10
        assert records['SPF']['value'].startswith('v=spf1')
        assert records['DKIM']['value'] == 'v=DKIM1; k=rsa; p=MIIBKEY'
        assert records['DKIM']['generated'] is True
        assert records['DMARC']['value'].startswith('v=DMARC1')
        assert 'rua=mailto:postmaster@mail.example.test' in records['DMARC']['value']
        assert '"dev"' not in body['guidance'] and 'Geliştirme' in body['guidance']


def test_dns_requires_visible_domain(auth):
    client, admin, login, user, password, dsn = auth
    reseller = make_reseller(client, admin, user, 'dns-r1')
    customer = user('dns-c1', 'customer', reseller['id'])
    stranger = user('dns-c2', 'customer', reseller['id'])
    site_id, site_domain = seed_site(dsn, customer['id'], 'dns.example.test')
    with client_for(dsn) as mail:
        enable(mail, admin)
        create_domain(mail, admin, site_domain, site_id=site_id)
        assert mail.get('/admin/mail/dns/dns.example.test',
                        headers=login('dns-c1')).status_code == 200
        assert mail.get('/admin/mail/dns/dns.example.test',
                        headers=login('dns-c2')).status_code == 404
        assert mail.get('/admin/mail/dns/not%20a%20domain',
                        headers=admin).status_code == 422


# ------------------------------------------------------------------------- sync
def test_sync_requires_stack(auth):
    _, admin, _, _, _, dsn = auth
    with client_for(dsn) as mail:
        assert mail.post('/admin/mail/sync', headers=admin).status_code == 503
        enable(mail, admin)
        assert mail.post('/admin/mail/sync', headers=admin).status_code == 200


# --------------------------------------------------------------- helper contract
def test_invoke_helper_uses_stdin_and_no_secret_argv(monkeypatch):
    captured = {}

    class Result:
        returncode = 0
        stdout = b'{"ok":true}'
        stderr = b''

    def fake_run(args, **kwargs):
        captured['args'] = args
        captured['input'] = kwargs.get('input')
        return Result()

    monkeypatch.setattr(hosting.subprocess, 'run', fake_run)
    result = hosting.invoke_helper('mailbox-set',
                                   {'password_crypt': HASH, 'quota_mb': 5})
    assert result == {'ok': True}
    assert captured['args'] == ['/usr/bin/sudo', '-n', hosting.HELPER, 'mailbox-set']
    assert all('$6$' not in part and 'password' not in part
               for part in captured['args'])
    assert b'password_crypt' in captured['input']


def test_invoke_helper_hides_stderr_and_maps_failure(monkeypatch):
    class Result:
        returncode = 2
        stdout = b''
        stderr = b'secret material in stderr'

    monkeypatch.setattr(hosting.subprocess, 'run',
                        lambda *a, **k: Result())
    with pytest.raises(RuntimeError) as error:
        hosting.invoke_helper('status', {})
    assert 'secret material' not in str(error.value)


def test_hash_password_never_returns_plaintext(monkeypatch):
    class Result:
        returncode = 0
        stdout = ('$6$' + 'a' * 16 + '$' + 'b' * 86).encode()

    monkeypatch.setattr(hosting.subprocess, 'run', lambda *a, **k: Result())
    value = hosting.hash_password(PASSWORD)
    assert value.startswith('{SHA512-CRYPT}$6$')
    assert PASSWORD not in value


def test_validators():
    assert hosting.normalize_domain(' Example.COM. ') == 'example.com'
    assert hosting.normalize_local('Info') == 'info'
    assert hosting.normalize_destination('Sales@Example.Test') == 'sales@example.test'
    for value in ('bad space', '-x', 'a' * 66):
        with pytest.raises(hosting.HTTPException):
            hosting.normalize_local(value)
    with pytest.raises(hosting.HTTPException):
        hosting.normalize_bind('999.1.1.1')
    with pytest.raises(hosting.HTTPException):
        hosting.clamp_quota(102401)
