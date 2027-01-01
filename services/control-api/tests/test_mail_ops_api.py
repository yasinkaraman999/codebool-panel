"""Mail operations API: role scope of the delivery log, queue, RBL and the
single-mailbox restore (DB-backed; skips without CONTROL_TEST_DATABASE_URL)."""
import pytest
from fastapi.testclient import TestClient

from app import create_app
from test_identity import auth  # noqa: F401  (shared fixture)
from test_mail_domain_api import (add_mailbox, enable_domain, enable_stack, fake_hash,
                                  make_subscription, owner_id)


class OpsHelper:
    def __init__(self):
        self.calls = []

    def __call__(self, action, payload):
        self.calls.append((action, payload))
        if action == 'status':
            return {'status': 'ok', 'services': {name: {'actual': 'active'} for name in
                                                 ('postfix', 'dovecot', 'opendkim')},
                    'mailboxes': {}, 'dkim': {}}
        if action == 'dkim-generate':
            return {'public_key': 'MIIBFAKEKEY'}
        if action == 'log-query':
            return {'status': 'ok', 'source': 'file', 'truncated': False, 'matched': 3,
                    'entries': [
                        {'time': 1, 'queue_id': 'AAAAA1', 'from': 'a@ops-a.example.test',
                         'to': 'x@far.test', 'status': 'sent'},
                        {'time': 2, 'queue_id': 'BBBBB2', 'from': 'leak@ops-b.example.test',
                         'to': 'y@far.test', 'status': 'sent'}]}
        if action == 'queue-list':
            return {'status': 'ok', 'total': 0, 'counts': {}, 'items': []}
        if action == 'queue-action':
            return {'status': 'ok', 'affected': 1}
        return {'status': 'ok'}

    def payloads(self, action):
        return [payload for name, payload in self.calls if name == action]


@pytest.fixture
def ops(auth):
    _, admin, login, user, password, dsn = auth
    helper = OpsHelper()
    app = create_app(dsn=dsn, runner=lambda *a: {'ok': True}, mail_helper=helper,
                     mail_hasher=fake_hash)
    with TestClient(app) as client:
        yield client, admin, login, user, helper


def tenant(client, admin, user, name, hostname):
    owner = owner_id(client, admin, user, name)
    sub = make_subscription(client, admin, owner, hostname)
    return sub['primary_domain_id']


def test_admin_mail_ops_routes_are_superadmin_only(ops):
    client, admin, login, user, _ = ops
    tenant(client, admin, user, 'ops-c', 'ops-c.example.test')
    customer = login('ops-c')
    for method, path, body in (('GET', '/admin/mail/log', None), ('GET', '/admin/mail/queue', None),
                               ('POST', '/admin/mail/queue', {'action': 'flush'}),
                               ('GET', '/admin/mail/rbl', None),
                               ('POST', '/admin/mail/rbl/check', None)):
        assert client.request(method, path, headers=customer, json=body).status_code == 403, path
    assert client.get('/admin/mail/queue', headers=admin).status_code == 200


def test_queue_action_validates_id(ops):
    client, admin, _, _, helper = ops
    assert client.post('/admin/mail/queue', headers=admin,
                       json={'action': 'delete', 'queue_id': 'ALL'}).status_code == 422
    assert client.post('/admin/mail/queue', headers=admin,
                       json={'action': 'delete'}).status_code == 422
    assert client.post('/admin/mail/queue', headers=admin,
                       json={'action': 'nuke', 'queue_id': '4FB2A1C3D'}).status_code == 422
    response = client.post('/admin/mail/queue', headers=admin,
                           json={'action': 'delete', 'queue_id': '4FB2A1C3D'})
    assert response.status_code == 200, response.text
    assert helper.payloads('queue-action')[-1] == {'action': 'delete', 'queue_id': '4FB2A1C3D'}


def test_domain_log_is_scoped_to_the_tenant_domain(ops):
    client, admin, login, user, helper = ops
    a = tenant(client, admin, user, 'ops-a', 'ops-a.example.test')
    b = tenant(client, admin, user, 'ops-b', 'ops-b.example.test')
    headers = login('ops-a')
    response = client.get('/domains/' + a + '/mail/log?hours=24', headers=headers)
    assert response.status_code == 200, response.text
    assert helper.payloads('log-query')[-1]['domains'] == ['ops-a.example.test']
    assert [row['queue_id'] for row in response.json()['entries']] == ['AAAAA1']
    assert client.get('/domains/' + b + '/mail/log', headers=headers).status_code == 404
    assert client.get('/domains/' + a + '/mail/log?hours=500', headers=headers).status_code == 422
    admin_view = client.get('/admin/mail/log', headers=admin).json()
    assert 'domains' not in helper.payloads('log-query')[-1]
    assert len(admin_view['entries']) == 2


def test_mailbox_restore_scope_and_confirmation(ops):
    client, admin, login, user, _ = ops
    enable_stack(client, admin)
    a = tenant(client, admin, user, 'ops-r', 'ops-r.example.test')
    b = tenant(client, admin, user, 'ops-s', 'ops-s.example.test')
    enable_domain(client, admin, a)
    box = add_mailbox(client, admin, a, 'info')
    headers = login('ops-r')
    listing = client.get('/domains/%s/mail/mailboxes/%s/backups' % (a, box['mailbox']['id']), headers=headers)
    assert listing.status_code == 200, listing.text
    assert listing.json()['can_restore'] is True and listing.json()['runs'] == []
    assert client.get('/domains/%s/mail/mailboxes/%s/backups' % (b, box['mailbox']['id']),
                      headers=headers).status_code == 404
    other = login('ops-s')
    assert client.post('/domains/%s/mail/mailboxes/%s/restore' % (a, box['mailbox']['id']), headers=other,
                       json={'run_id': '00000000-0000-0000-0000-000000000000',
                             'confirm': 'info'}).status_code == 404
    assert client.post('/domains/%s/mail/mailboxes/%s/restore' % (a, box['mailbox']['id']), headers=headers,
                       json={'run_id': '00000000-0000-0000-0000-000000000000',
                             'confirm': 'sales'}).status_code == 422
    assert client.post('/domains/%s/mail/mailboxes/%s/restore' % (a, box['mailbox']['id']), headers=headers,
                       json={'run_id': '00000000-0000-0000-0000-000000000000',
                             'confirm': 'info'}).status_code == 404
    assert client.get('/domains/%s/mail/restores' % a, headers=headers).json() == {'jobs': []}
