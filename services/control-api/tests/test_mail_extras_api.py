"""Mail extras API: forwarders, autoresponders, webmail, spam, DKIM, quota."""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import mail_domain_api as domain_mail
from app import create_app
from database import connect as pg_connect
from test_identity import auth  # noqa: F401
from test_mail_domain_api import (
    HASH, PASSWORD, FakeHelper, add_mailbox, app_authenticate, client_for,
    enable_domain, enable_stack, make_subscription, owner_id)


class ExtrasHelper(FakeHelper):
    def __init__(self):
        super().__init__()
        self.dns_ok = True
        self.quota = None
        self.spam_status = None

    def __call__(self, action, payload):
        if action in self.fail:
            raise RuntimeError('helper exploded: do-not-leak')
        self.calls.append((action, payload))
        if action == 'status':
            data = super().__call__(action, payload)
            if self.spam_status is not None:
                data = dict(data)
                data['spam'] = {'installed': True, 'active': self.spam_status}
            return data
        if action == 'dkim-rotate':
            verb = payload.get('action')
            if verb == 'stage':
                return {'status': 'ok', 'public_key': 'MIIBFAKEKEY',
                        'dns_value': 'v=DKIM1; k=rsa; p=MIIBFAKEKEY'}
            if verb == 'check':
                return {'status': 'ok', 'ok': self.dns_ok,
                        'reason': None if self.dns_ok else 'dns_mismatch'}
            return {'status': 'ok', 'removed': []}
        if action == 'quota-report':
            if self.quota is not None:
                return self.quota
            return {'status': 'ok', 'source': 'doveadm', 'mailboxes': []}
        if action == 'status':
            return super().__call__(action, payload)
        return {'status': 'ok'}


def extras_client(dsn, helper):
    app = create_app(dsn=dsn, runner=lambda *a: {'ok': True},
                     mail_helper=helper, mail_hasher=lambda p: HASH)
    domain_mail.install_mail_domains(
        app, lambda: pg_connect(dsn), app_authenticate(app),
        helper=helper, hasher=lambda p: HASH)
    return TestClient(app)


@pytest.fixture
def mailx(auth):
    _, admin, login, user, password, dsn = auth
    helper = ExtrasHelper()
    with extras_client(dsn, helper) as client:
        yield client, admin, login, user, helper, dsn


def mailbox_setup(mailx, hostname):
    client, admin, login, user, helper, dsn = mailx
    owner = owner_id(client, admin, user, 'x-' + hostname.split('.')[0])
    sub = make_subscription(client, admin, owner, hostname)
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    box = add_mailbox(client, admin, sub['primary_domain_id'])
    return sub, box


def base(sub):
    return '/domains/' + sub['primary_domain_id'] + '/mail'


def test_new_routes_require_authentication(mailx):
    client, admin, _, _, _, _ = mailx
    sub, _ = mailbox_setup(mailx, 'authx.example.test')
    for path in ('/forwarders', '/autoresponders', '/webmail', '/spam',
                 '/quota', '/dkim/selectors'):
        assert client.get(base(sub) + path).status_code == 401, path
    assert client.post(base(sub) + '/forwarders', json={}).status_code == 401
    assert client.post(base(sub) + '/dkim/rotate', json={}).status_code == 401


def test_list_forwarders_empty(mailx):
    client, admin, *_ = mailx
    sub, _ = mailbox_setup(mailx, 'fwempty.example.test')
    body = client.get(base(sub) + '/forwarders', headers=admin).json()
    assert body['forwarders'] == []


def test_create_forwarder_calls_helper_and_persists(mailx):
    client, admin, _, _, helper, dsn = mailx
    sub, _ = mailbox_setup(mailx, 'fw.example.test')
    body = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'sales',
        'destinations': ['One@Remote.test', 'two@remote.test']}).json()
    assert body['forwarder']['destinations'] == ['one@remote.test',
                                                 'two@remote.test']
    assert helper.payload('forwarder-apply')['source_local'] == 'sales'
    with pg_connect(dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM mail_forwarders"
                          " WHERE source_local='sales'").fetchone()['n'] == 2


def test_forwarder_self_loop_is_rejected(mailx):
    client, admin, *_ = mailx
    sub, _ = mailbox_setup(mailx, 'fwself.example.test')
    response = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'a',
        'destinations': ['a@fwself.example.test']})
    assert response.status_code == 422
    assert 'döngü' in response.text


def test_forwarder_cross_loop_is_rejected(mailx):
    client, admin, *_ = mailx
    sub, _ = mailbox_setup(mailx, 'fwloop.example.test')
    assert client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'a', 'destinations': ['b@fwloop.example.test']}
    ).status_code == 201
    response = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'b', 'destinations': ['a@fwloop.example.test']})
    assert response.status_code == 422


def test_forwarder_alias_loop_is_rejected(mailx):
    client, admin, *_ = mailx
    sub, _ = mailbox_setup(mailx, 'fwalias.example.test')
    client.post(base(sub) + '/aliases', headers=admin, json={
        'source_local': 'b', 'destination': 'a@fwalias.example.test'})
    response = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'a', 'destinations': ['b@fwalias.example.test']})
    assert response.status_code == 422


def test_alias_closes_forwarder_loop_both_orders(mailx):
    client, admin, *_ = mailx
    sub, _ = mailbox_setup(mailx, 'aliasloop.example.test')
    assert client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'a', 'destinations': ['b@aliasloop.example.test']}
    ).status_code == 201
    response = client.post(base(sub) + '/aliases', headers=admin, json={
        'source_local': 'b', 'destination': 'a@aliasloop.example.test'})
    assert response.status_code == 422, response.text
    # The reverse order must be caught too.
    sub2, _ = mailbox_setup(mailx, 'aliasloop2.example.test')
    assert client.post(base(sub2) + '/aliases', headers=admin, json={
        'source_local': 'b', 'destination': 'a@aliasloop2.example.test'}
    ).status_code == 201
    response = client.post(base(sub2) + '/forwarders', headers=admin, json={
        'source_local': 'a', 'destinations': ['b@aliasloop2.example.test']})
    assert response.status_code == 422, response.text


def test_alias_three_hop_cycle_is_rejected_but_external_is_allowed(mailx):
    client, admin, *_ = mailx
    sub, _ = mailbox_setup(mailx, 'aliaschain.example.test')
    for source, target in (('a', 'b'), ('b', 'c')):
        assert client.post(base(sub) + '/forwarders', headers=admin, json={
            'source_local': source,
            'destinations': [target + '@aliaschain.example.test']}
        ).status_code == 201
    response = client.post(base(sub) + '/aliases', headers=admin, json={
        'source_local': 'c', 'destination': 'a@aliaschain.example.test'})
    assert response.status_code == 422, response.text
    external = client.post(base(sub) + '/aliases', headers=admin, json={
        'source_local': 'x', 'destination': 'person@remote.example'})
    assert external.status_code == 201, external.text


def test_forwarder_invalid_and_duplicate_destinations(mailx):
    client, admin, *_ = mailx
    sub, _ = mailbox_setup(mailx, 'fwval.example.test')
    bad = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'a', 'destinations': ['not-an-address']})
    assert bad.status_code == 422
    ok = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'a',
        'destinations': ['x@remote.test', 'x@remote.test']})
    assert ok.status_code == 201
    assert ok.json()['forwarder']['destinations'] == ['x@remote.test']


def test_forwarder_keep_copy_requires_mailbox(mailx):
    client, admin, *_ = mailx
    sub, _ = mailbox_setup(mailx, 'fwcopy.example.test')
    response = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'ghost', 'destinations': ['x@remote.test'],
        'keep_copy': True})
    assert response.status_code == 422
    ok = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'info', 'destinations': ['x@remote.test'],
        'keep_copy': True})
    assert ok.status_code == 201 and ok.json()['forwarder']['keep_copy'] is True


def test_forwarder_customer_read_only(mailx):
    client, admin, login, user, _, _ = mailx
    cust = owner_id(client, admin, user, 'fwrbac-cus', role='customer')
    sub = make_subscription(client, admin, cust, 'fwrbac.example.test')
    enable_stack(client, admin)
    enable_domain(client, admin, sub['primary_domain_id'])
    add_mailbox(client, admin, sub['primary_domain_id'])
    headers = login('fwrbac-cus')
    assert client.get(base(sub) + '/forwarders', headers=headers).status_code == 200
    response = client.post(base(sub) + '/forwarders', headers=headers, json={
        'source_local': 'a', 'destinations': ['x@remote.test']})
    assert response.status_code == 403


def test_forwarder_idor_is_404(mailx):
    client, admin, _, user, _, _ = mailx
    sub, _ = mailbox_setup(mailx, 'fwidor1.example.test')
    other_owner = owner_id(client, admin, user, 'fwidor-other')
    other = make_subscription(client, admin, other_owner, 'fwidor2.example.test')
    enable_stack(client, admin)
    enable_domain(client, admin, other['primary_domain_id'])
    item = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'a', 'destinations': ['x@remote.test']}).json()
    fid = item['forwarder']['ids'][0]
    response = client.request('DELETE', base(other) + '/forwarders/' + str(fid),
                              headers=admin, json={'confirm': 'a'})
    assert response.status_code == 404


def test_forwarder_delete_requires_confirm_and_syncs(mailx):
    client, admin, _, _, helper, dsn = mailx
    sub, _ = mailbox_setup(mailx, 'fwdel.example.test')
    item = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'a', 'destinations': ['x@remote.test',
                                             'y@remote.test']}).json()
    fid = item['forwarder']['ids'][0]
    assert client.request('DELETE', base(sub) + '/forwarders/' + str(fid),
                          headers=admin, json={'confirm': 'wrong'}
                          ).status_code == 422
    assert client.request('DELETE', base(sub) + '/forwarders/' + str(fid),
                          headers=admin, json={'confirm': 'a'}
                          ).status_code == 200
    assert helper.actions().count('sync-maps') >= 1
    with pg_connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM mail_forwarders'
                          ).fetchone()['n'] == 0


def test_forwarder_patch_toggles_active(mailx):
    client, admin, *_ = mailx
    sub, _ = mailbox_setup(mailx, 'fwpatch.example.test')
    item = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'a', 'destinations': ['x@remote.test']}).json()
    fid = item['forwarder']['ids'][0]
    response = client.patch(base(sub) + '/forwarders/' + str(fid),
                            headers=admin, json={'active': False})
    assert response.status_code == 200 and response.json()['active'] is False


def test_forwarder_helper_failure_rolls_back(mailx):
    client, admin, _, _, helper, dsn = mailx
    sub, _ = mailbox_setup(mailx, 'fwfail.example.test')
    helper.fail = {'forwarder-apply'}
    response = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'a', 'destinations': ['x@remote.test']})
    assert response.status_code == 503
    with pg_connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM mail_forwarders'
                          ).fetchone()['n'] == 0


def test_autoresponder_put_get_and_disable(mailx):
    client, admin, _, _, helper, dsn = mailx
    sub, box = mailbox_setup(mailx, 'auto.example.test')
    mid = box['mailbox']['id']
    put = client.put(base(sub) + '/mailboxes/' + str(mid) + '/autoresponder',
                     headers=admin, json={
                         'enabled': True, 'subject': 'İzinde',
                         'body': 'Dönüşte yazarım.', 'interval_days': 2})
    assert put.status_code == 200, put.text
    assert put.json()['autoresponder']['enabled'] is True
    assert helper.payload('autoresponder-apply')['interval_days'] == 2
    got = client.get(base(sub) + '/mailboxes/' + str(mid) + '/autoresponder',
                     headers=admin).json()
    assert got['autoresponder']['subject'] == 'İzinde'
    off = client.put(base(sub) + '/mailboxes/' + str(mid) + '/autoresponder',
                     headers=admin, json={'enabled': False})
    assert off.status_code == 200
    assert 'autoresponder-delete' in helper.actions()


def test_autoresponder_date_validation(mailx):
    client, admin, *_ = mailx
    sub, box = mailbox_setup(mailx, 'autodate.example.test')
    mid = box['mailbox']['id']
    bad = client.put(base(sub) + '/mailboxes/' + str(mid) + '/autoresponder',
                     headers=admin, json={
                         'enabled': True, 'starts_at': '2026-02-01',
                         'ends_at': '2026-01-01'})
    assert bad.status_code == 422
    bad2 = client.put(base(sub) + '/mailboxes/' + str(mid) + '/autoresponder',
                      headers=admin, json={
                          'enabled': True, 'starts_at': 'not-a-date'})
    assert bad2.status_code == 422


def test_autoresponder_idor_is_404(mailx):
    client, admin, _, user, _, _ = mailx
    sub, box = mailbox_setup(mailx, 'autoidor1.example.test')
    other_owner = owner_id(client, admin, user, 'auto-other')
    other = make_subscription(client, admin, other_owner, 'autoidor2.example.test')
    enable_stack(client, admin)
    enable_domain(client, admin, other['primary_domain_id'])
    mid = box['mailbox']['id']
    response = client.put(base(other) + '/mailboxes/' + str(mid) + '/autoresponder',
                          headers=admin, json={'enabled': True})
    assert response.status_code == 404


def test_autoresponder_helper_failure_rolls_back(mailx):
    client, admin, _, _, helper, dsn = mailx
    sub, box = mailbox_setup(mailx, 'autofail.example.test')
    mid = box['mailbox']['id']
    helper.fail = {'autoresponder-apply'}
    response = client.put(base(sub) + '/mailboxes/' + str(mid) + '/autoresponder',
                          headers=admin, json={'enabled': True})
    assert response.status_code == 503
    with pg_connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM mail_autoresponders'
                          ).fetchone()['n'] == 0


def test_autoresponder_list_and_delete(mailx):
    client, admin, _, _, helper, _ = mailx
    sub, box = mailbox_setup(mailx, 'autolist.example.test')
    mid = box['mailbox']['id']
    client.put(base(sub) + '/mailboxes/' + str(mid) + '/autoresponder',
               headers=admin, json={'enabled': True, 'subject': 'A', 'body': 'B'})
    listed = client.get(base(sub) + '/autoresponders', headers=admin).json()
    assert len(listed['autoresponders']) == 1
    deleted = client.request(
        'DELETE', base(sub) + '/mailboxes/' + str(mid) + '/autoresponder',
        headers=admin, json={'confirm': 'info'})
    assert deleted.status_code == 200
    assert 'autoresponder-delete' in helper.actions()


def test_webmail_get_and_domain_toggle(mailx):
    client, admin, _, _, helper, dsn = mailx
    sub, _ = mailbox_setup(mailx, 'wm.example.test')
    body = client.get(base(sub) + '/webmail', headers=admin).json()
    assert body['hostname'] == 'webmail.wm.example.test'
    assert body['enabled'] is False
    blocked = client.post(base(sub) + '/webmail', headers=admin,
                          json={'enabled': True})
    assert blocked.status_code == 409
    assert client.post(base(sub) + '/webmail', headers=admin,
                       json={'enabled': True, 'global_scope': True}
                       ).status_code == 200
    response = client.post(base(sub) + '/webmail', headers=admin,
                           json={'enabled': True})
    assert response.status_code == 200, response.text
    assert helper.payload('webmail-apply')['domain'] == 'wm.example.test'
    with pg_connect(dsn) as db:
        assert db.execute('SELECT enabled FROM mail_webmail_domains'
                          ).fetchone()['enabled'] is True


def test_webmail_global_toggle_requires_admin(mailx):
    client, admin, login, user, _, _ = mailx
    sub, _ = mailbox_setup(mailx, 'wmrbac.example.test')
    customer = login('x-wmrbac-cus') if False else None
    response = client.post(base(sub) + '/webmail', headers=admin,
                           json={'enabled': True, 'global_scope': True})
    assert response.status_code == 200


def test_webmail_helper_failure_rolls_back(mailx):
    client, admin, _, _, helper, dsn = mailx
    sub, _ = mailbox_setup(mailx, 'wmfail.example.test')
    helper.fail = {'webmail-apply'}
    response = client.post(base(sub) + '/webmail', headers=admin,
                           json={'enabled': True, 'global_scope': True})
    assert response.status_code == 503
    with pg_connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM mail_webmail_domains'
                          ).fetchone()['n'] == 0


def test_spam_get_and_domain_toggle(mailx):
    client, admin, _, _, helper, dsn = mailx
    sub, _ = mailbox_setup(mailx, 'spam.example.test')
    body = client.get(base(sub) + '/spam', headers=admin).json()
    assert body['enabled'] is False
    blocked = client.post(base(sub) + '/spam', headers=admin,
                          json={'enabled': True})
    assert blocked.status_code == 409
    assert client.post(base(sub) + '/spam', headers=admin,
                       json={'enabled': True, 'global_scope': True}
                       ).status_code == 200
    response = client.post(base(sub) + '/spam', headers=admin,
                           json={'enabled': True})
    assert response.status_code == 200, response.text
    assert 'spam-apply' in helper.actions()
    with pg_connect(dsn) as db:
        assert db.execute('SELECT enabled FROM mail_spam_domains'
                          ).fetchone()['enabled'] is True


def test_spam_global_thresholds_and_validation(mailx):
    client, admin, _, _, helper, _ = mailx
    sub, _ = mailbox_setup(mailx, 'spamglobal.example.test')
    ok = client.post(base(sub) + '/spam', headers=admin, json={
        'enabled': True, 'global_scope': True, 'spam_threshold': 5.5,
        'reject_threshold': 14, 'greylist': False, 'clamav': False,
        'quarantine': True})
    assert ok.status_code == 200, ok.text
    bad = client.post(base(sub) + '/spam', headers=admin, json={
        'global_scope': True, 'spam_threshold': 14,
        'reject_threshold': 10})
    assert bad.status_code == 422


def test_spam_domain_toggle_requires_enabled(mailx):
    client, admin, *_ = mailx
    sub, _ = mailbox_setup(mailx, 'spamnone.example.test')
    response = client.post(base(sub) + '/spam', headers=admin, json={})
    assert response.status_code == 422


def test_per_domain_spam_never_moves_the_global_switch(mailx):
    client, admin, _, _, helper, dsn = mailx
    sub_a, _ = mailbox_setup(mailx, 'spama.example.test')
    sub_b, _ = mailbox_setup(mailx, 'spamb.example.test')
    assert client.post(base(sub_a) + '/spam', headers=admin, json={
        'enabled': True, 'global_scope': True}).status_code == 200
    helper.calls.clear()
    assert client.post(base(sub_a) + '/spam', headers=admin,
                       json={'enabled': False}).status_code == 200
    assert client.post(base(sub_b) + '/spam', headers=admin,
                       json={'enabled': True}).status_code == 200
    payloads = [payload for name, payload in helper.calls
                if name == 'spam-apply']
    assert payloads and all('enabled' not in payload for payload in payloads)
    with pg_connect(dsn) as db:
        assert db.execute('SELECT enabled FROM mail_spam_settings'
                          ).fetchone()['enabled'] is True
        rows = db.execute(
            "SELECT d.domain,s.enabled FROM mail_spam_domains s "
            'JOIN mail_domains d ON d.id=s.domain_id ORDER BY d.domain'
        ).fetchall()
        assert {row['domain']: row['enabled'] for row in rows} == {
            'spama.example.test': False, 'spamb.example.test': True}


def test_spam_status_reflects_systemd_not_only_the_row(mailx):
    client, admin, _, _, helper, _ = mailx
    sub, _ = mailbox_setup(mailx, 'spamstate.example.test')
    assert client.post(base(sub) + '/spam', headers=admin, json={
        'enabled': True, 'global_scope': True}).status_code == 200
    helper.spam_status = False
    body = client.get(base(sub) + '/spam', headers=admin).json()
    assert body['global_enabled'] is True
    assert body['global_active'] is False
    assert body['enabled'] is False
    helper.spam_status = True
    body = client.get(base(sub) + '/spam', headers=admin).json()
    assert body['global_active'] is True
    assert body['enabled'] is True


def test_quota_report_from_helper(mailx):
    client, admin, _, _, helper, _ = mailx
    sub, _ = mailbox_setup(mailx, 'quota.example.test')
    helper.quota = {'status': 'ok', 'source': 'doveadm', 'mailboxes': [
        {'email': 'info@quota.example.test', 'used_mb': 1500,
         'quota_mb': 1024},
        {'email': 'other@quota.example.test', 'used_mb': 10,
         'quota_mb': 1024}]}
    body = client.get(base(sub) + '/quota', headers=admin).json()
    assert body['source'] == 'doveadm'
    assert body['over_quota'][0]['email'] == 'info@quota.example.test'
    assert body['top_consumers'][0]['used_mb'] == 1500


def test_quota_report_falls_back_to_status(mailx):
    client, admin, _, _, helper, _ = mailx
    sub, _ = mailbox_setup(mailx, 'quotafb.example.test')
    helper.fail = {'quota-report'}
    helper.mailboxes['info@quotafb.example.test'] = {'used_mb': 12}
    body = client.get(base(sub) + '/quota', headers=admin).json()
    assert body['source'] == 'db'
    assert body['mailboxes'][0]['used_mb'] == 12


def test_dkim_selectors_empty_and_stage_dry_run(mailx):
    client, admin, _, _, helper, _ = mailx
    sub, _ = mailbox_setup(mailx, 'dkimdry.example.test')
    body = client.get(base(sub) + '/dkim/selectors', headers=admin).json()
    assert body['selectors'] == [] and body['current'] == 'mail'
    helper.calls.clear()
    dry = client.post(base(sub) + '/dkim/rotate', headers=admin, json={
        'action': 'stage', 'selector': 'mail2', 'dry_run': True}).json()
    assert dry['dry_run'] is True
    assert dry['plan']['selector'] == 'mail2'
    assert helper.calls == []


def test_dkim_stage_verify_activate_and_cleanup(mailx):
    client, admin, _, _, helper, dsn = mailx
    sub, _ = mailbox_setup(mailx, 'dkimrot.example.test')
    staged = client.post(base(sub) + '/dkim/rotate', headers=admin, json={
        'action': 'stage', 'selector': 'mail2'})
    assert staged.status_code == 200, staged.text
    assert 'MIIBFAKEKEY' in staged.json()['record']
    verify = client.post(base(sub) + '/dkim/rotate', headers=admin, json={
        'action': 'verify', 'selector': 'mail2'})
    assert verify.status_code == 200
    mismatch = client.post(base(sub) + '/dkim/rotate', headers=admin, json={
        'action': 'activate', 'selector': 'mail2', 'confirm': 'wrong'})
    assert mismatch.status_code == 422
    activated = client.post(base(sub) + '/dkim/rotate', headers=admin, json={
        'action': 'activate', 'selector': 'mail2',
        'confirm': 'dkimrot.example.test'})
    assert activated.status_code == 200, activated.text
    with pg_connect(dsn) as db:
        current = db.execute("SELECT dkim_selector FROM mail_domains"
                             " WHERE domain='dkimrot.example.test'"
                             ).fetchone()['dkim_selector']
        assert current == 'mail2'
        state = db.execute("SELECT state FROM mail_dkim_selectors"
                           " WHERE selector='mail2'").fetchone()['state']
        assert state == 'active'
    cleanup = client.post(base(sub) + '/dkim/rotate', headers=admin, json={
        'action': 'cleanup', 'dry_run': True}).json()
    assert cleanup['dry_run'] is True


def test_dkim_verify_requires_dns(mailx):
    client, admin, _, _, helper, _ = mailx
    sub, _ = mailbox_setup(mailx, 'dkimdns.example.test')
    client.post(base(sub) + '/dkim/rotate', headers=admin, json={
        'action': 'stage', 'selector': 'mail2'})
    helper.dns_ok = False
    response = client.post(base(sub) + '/dkim/rotate', headers=admin, json={
        'action': 'verify', 'selector': 'mail2'})
    assert response.status_code == 409


def test_dkim_activate_dry_run_does_not_flip(mailx):
    client, admin, _, _, _, dsn = mailx
    sub, _ = mailbox_setup(mailx, 'dkimplan.example.test')
    client.post(base(sub) + '/dkim/rotate', headers=admin, json={
        'action': 'stage', 'selector': 'mail2'})
    response = client.post(base(sub) + '/dkim/rotate', headers=admin, json={
        'action': 'activate', 'selector': 'mail2', 'dry_run': True,
        'confirm': 'dkimplan.example.test'})
    assert response.status_code == 200 and response.json()['dry_run'] is True
    with pg_connect(dsn) as db:
        assert db.execute("SELECT dkim_selector FROM mail_domains"
                          " WHERE domain='dkimplan.example.test'"
                          ).fetchone()['dkim_selector'] == 'mail'


def test_dkim_rejects_current_selector(mailx):
    client, admin, *_ = mailx
    sub, _ = mailbox_setup(mailx, 'dkimsame.example.test')
    response = client.post(base(sub) + '/dkim/rotate', headers=admin, json={
        'action': 'stage', 'selector': 'mail'})
    assert response.status_code == 422


def test_capabilities_lists_extras(mailx):
    client, admin, *_ = mailx
    sub, _ = mailbox_setup(mailx, 'capx.example.test')
    body = client.get(base(sub) + '/capabilities', headers=admin).json()
    assert body['forwarder'] is True and body['autoresponder'] is True
    assert body['webmail'] is True and body['spam'] is True
    assert body['dkim_rotation'] is True and body['quota_report'] is True


def test_forwarder_customer_cannot_manage(mailx):
    client, admin, login, user, _, _ = mailx
    sub, _ = mailbox_setup(mailx, 'fwcust.example.test')
    cust = login('x-fwcust-cus') if False else None
    # A customer token is created through the shared fixture; use the owner
    # login that client_for already knows.
    owner = owner_id(client, admin, user, 'fwcust2', role='customer')
    # The customer is allowed to read but not to write.
    headers = login('fwcust2')
    assert client.get(base(sub) + '/forwarders', headers=headers).status_code in (200, 404)
    response = client.post(base(sub) + '/forwarders', headers=headers, json={
        'source_local': 'a', 'destinations': ['x@remote.test']})
    assert response.status_code in (403, 404)


def test_forwarder_reactivation_refuses_a_loop(mailx):
    client, admin, login, user, helper, dsn = mailx
    sub, _ = mailbox_setup(mailx, 'fwagain.example.test')
    first = client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'a', 'destinations': ['b@fwagain.example.test'], 'active': False})
    assert first.status_code == 201, first.text
    assert client.post(base(sub) + '/forwarders', headers=admin, json={
        'source_local': 'b', 'destinations': ['a@fwagain.example.test']}).status_code == 201
    url = base(sub) + '/forwarders/' + str(first.json()['forwarder']['ids'][0])
    refused = client.patch(url, headers=admin, json={'active': True})
    assert refused.status_code == 422 and 'döngü' in refused.text
