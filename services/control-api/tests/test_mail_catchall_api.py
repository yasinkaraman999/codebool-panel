"""Per-domain catch-all (migration 070): API scoping, validation, rollback."""
from database import connect as pg_connect
from test_identity import auth  # noqa: F401  (shared fixture)
from test_mail_domain_api import (  # noqa: F401  (fixture + helpers)
    add_mailbox, assert_no_secret, mail, mailbox_setup, make_subscription,
    owner_id)


def _path(sub):
    return '/domains/' + sub['primary_domain_id'] + '/mail/catchall'


def _column(dsn, hostname):
    with pg_connect(dsn) as db:
        return db.execute('SELECT catchall_mailbox_id FROM mail_domains WHERE domain=%s',
                          (hostname,)).fetchone()['catchall_mailbox_id']


def test_catchall_defaults_off_and_turns_on_and_off(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'catch.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'], 'info')['mailbox']
    initial = client.get(_path(sub), headers=admin).json()
    assert initial['enabled'] is False and initial['mailbox_id'] is None
    assert [item['email'] for item in initial['mailboxes']] == ['info@catch.example.test']
    assert_no_secret(initial)

    on = client.put(_path(sub), headers=admin, json={'mailbox_id': box['id']})
    assert on.status_code == 200, on.text
    assert on.json()['address'] == 'info@catch.example.test'
    assert 'sync-maps' in helper.actions()
    assert _column(dsn, 'catch.example.test') == box['id']
    status = client.get('/domains/' + sub['primary_domain_id'] + '/mail',
                        headers=admin).json()
    assert status['catchall']['enabled'] is True
    assert status['client']['pop3'] == {'port': 995, 'security': 'ssl',
                                        'starttls_port': 110}
    assert status['capabilities']['catchall'] is True

    off = client.put(_path(sub), headers=admin, json={'mailbox_id': None})
    assert off.status_code == 200 and off.json()['enabled'] is False
    assert _column(dsn, 'catch.example.test') is None


def test_catchall_rejects_other_domain_mailbox(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'catcha.example.test')
    other_owner = owner_id(client, admin, user, 'catch-other')
    other = make_subscription(client, admin, other_owner, 'catchb.example.test')
    client.post('/domains/' + other['primary_domain_id'] + '/mail/enable',
                headers=admin, json={})
    foreign = add_mailbox(client, admin, other['primary_domain_id'], 'x')['mailbox']
    response = client.put(_path(sub), headers=admin, json={'mailbox_id': foreign['id']})
    assert response.status_code == 404
    assert _column(dsn, 'catcha.example.test') is None


def test_catchall_rejects_inactive_mailbox_and_extra_fields(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'catchi.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'], 'info')['mailbox']
    assert client.patch('/domains/' + sub['primary_domain_id'] + '/mail/mailboxes/' +
                        str(box['id']), headers=admin,
                        json={'active': False}).status_code == 200
    assert client.put(_path(sub), headers=admin,
                      json={'mailbox_id': box['id']}).status_code == 422
    # No external target field exists: it cannot become a relay.
    assert client.put(_path(sub), headers=admin,
                      json={'mailbox_id': None,
                            'destination': 'x@remote.test'}).status_code == 422


def test_catchall_customer_reads_but_cannot_manage(mail):
    client, admin, login, user, helper, dsn = mail
    owner = owner_id(client, admin, user, 'catch-cust')
    sub = make_subscription(client, admin, owner, 'catchc.example.test')
    client.post('/admin/mail/services/stack', headers=admin,
                json={'on': True, 'confirm': 'etkinleştir'})
    client.post('/domains/' + sub['primary_domain_id'] + '/mail/enable',
                headers=admin, json={})
    box = add_mailbox(client, admin, sub['primary_domain_id'], 'info')['mailbox']
    headers = login('catch-cust')
    read = client.get(_path(sub), headers=headers)
    assert read.status_code == 200 and read.json()['permissions'] == {'manage': False}
    assert client.put(_path(sub), headers=headers,
                      json={'mailbox_id': box['id']}).status_code == 403


def test_catchall_sync_failure_rolls_back(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'catchs.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'], 'info')['mailbox']
    helper.fail = {'sync-maps'}
    response = client.put(_path(sub), headers=admin, json={'mailbox_id': box['id']})
    assert response.status_code == 503
    assert _column(dsn, 'catchs.example.test') is None


def test_catchall_cleared_when_mailbox_deleted(mail):
    client, admin, login, user, helper, dsn, sub = mailbox_setup(mail, 'catchd.example.test')
    box = add_mailbox(client, admin, sub['primary_domain_id'], 'info')['mailbox']
    assert client.put(_path(sub), headers=admin,
                      json={'mailbox_id': box['id']}).status_code == 200
    deleted = client.request('DELETE', '/domains/' + sub['primary_domain_id'] +
                             '/mail/mailboxes/' + str(box['id']),
                             headers=admin, json={'confirm': 'info'})
    assert deleted.status_code == 200, deleted.text
    assert _column(dsn, 'catchd.example.test') is None
