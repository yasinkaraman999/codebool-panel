"""Admin mail API: role gates, validation, typed confirmation, queue actions."""
import json
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app import create_app
from database import connect
from mail_fake_smtp import FakeSMTPServer
from test_identity import auth  # noqa: F401  (fixture shared by API suites)

SECRET = 'api-secret-value-123'

BASE = {'host': '127.0.0.1', 'port': 2525, 'mode': 'plain', 'username': '',
        'from_addr': 'bildirim@example.test', 'from_name': 'CloudPanel',
        'reply_to': '', 'enabled': False, 'tls_verify': True, 'confirm': ''}


@pytest.fixture
def mail(auth, tmp_path):
    client, admin, login, user, password, dsn = auth
    env = tmp_path / 'smtp.env'
    env.write_text('SMTP_PASSWORD=%s\n' % SECRET)
    env.chmod(0o600)

    def factory():
        return TestClient(create_app(dsn=dsn, runner=lambda *a: {'ok': True},
                                     provisioner=lambda sid: {'status': 'ready'},
                                     mail_env_path=str(env)))

    yield factory, dsn, env, admin, login, user


def insert_outbox(dsn, status='failed', key=None, subject='Konu'):
    with connect(dsn) as db:
        return str(db.execute(
            'INSERT INTO mail_outbox("to",subject,body_text,idempotency_key,status,sent_at)'
            ' VALUES(%s,%s,%s,%s,%s, CASE WHEN %s=\'sent\' THEN now() END) RETURNING id',
            ('alic@example.test', subject, 'gövde', key or uuid4().hex, status, status)
        ).fetchone()['id'])


def test_every_mail_route_is_superadmin_only(mail):
    factory, dsn, env, admin, login, user = mail
    with factory() as client:
        reseller = user('mail-reseller', 'reseller')
        client.put('/resellers/' + reseller['id'] + '/quota', headers=admin,
                   json={'max_customers': 2, 'max_sites': 2, 'ram_mb': 256,
                         'cpu_millis': 500})
        user('mail-customer', 'customer', reseller['id'])
        assert client.get('/admin/mail/settings').status_code == 401
        assert client.put('/admin/mail/settings', json=BASE).status_code == 401
        assert client.post('/admin/mail/test').status_code == 401
        for path in ('/admin/mail/settings', '/admin/mail/outbox',
                     '/admin/mail/events', '/admin/mail/preferences',
                     '/admin/mail/health'):
            assert client.get(path, headers=login('mail-customer')).status_code == 403
        assert client.put('/admin/mail/preferences',
                          headers=login('mail-customer'), json={}).status_code == 403
        assert client.get('/admin/mail/settings', headers=admin).status_code == 200


def test_settings_response_never_contains_the_secret(mail):
    factory, dsn, env, admin, login, user = mail
    with factory() as client:
        response = client.get('/admin/mail/settings', headers=admin)
        assert response.status_code == 200
        payload = response.json()
        assert payload['smtp_env']['configured'] is True
        assert payload['smtp_env']['ok'] is True
        assert SECRET not in response.text
        assert 'password' not in {key.lower() for key in payload['settings']}
        assert 'password' not in response.text.lower()


@pytest.mark.parametrize('override', [
    {'host': 'bad host!'},
    {'from_addr': 'not-an-address'},
    {'reply_to': 'a@b'},
    {'port': 70000},
    {'mode': 'implicit'},
    {'from_name': 'x\r\nBcc: evil@example.test'},
])
def test_settings_validation_rejects_bad_values(mail, override):
    factory, dsn, env, admin, login, user = mail
    with factory() as client:
        response = client.put('/admin/mail/settings', headers=admin,
                              json={**BASE, **override})
        assert response.status_code == 422


def test_settings_reject_password_fields_and_secret_values(mail):
    factory, dsn, env, admin, login, user = mail
    with factory() as client:
        assert client.put('/admin/mail/settings', headers=admin,
                          json={**BASE, 'password': SECRET}).status_code == 422
        response = client.put('/admin/mail/settings', headers=admin,
                              json={**BASE, 'from_name': 'password=%s' % SECRET})
        assert response.status_code == 422
        assert SECRET not in response.text


def test_live_enable_requires_typed_confirmation(mail):
    factory, dsn, env, admin, login, user = mail
    with factory() as client:
        denied = client.put('/admin/mail/settings', headers=admin,
                            json={**BASE, 'enabled': True})
        assert denied.status_code == 422
        assert 'etkinleştir' in denied.json()['detail']
        ok = client.put('/admin/mail/settings', headers=admin,
                        json={**BASE, 'enabled': True, 'confirm': 'etkinleştir'})
        assert ok.status_code == 200
        assert ok.json()['settings']['enabled'] is True
        # Editing an already enabled configuration needs no confirmation.
        again = client.put('/admin/mail/settings', headers=admin,
                           json={**BASE, 'enabled': True, 'port': 2526})
        assert again.status_code == 200 and again.json()['settings']['port'] == 2526


def test_enable_requires_host_and_sender(mail):
    factory, dsn, env, admin, login, user = mail
    with factory() as client:
        body = {**BASE, 'host': '', 'from_addr': '', 'enabled': True,
                'confirm': 'etkinleştir'}
        assert client.put('/admin/mail/settings', headers=admin, json=body).status_code == 422


def test_test_send_is_409_while_disabled(mail):
    factory, dsn, env, admin, login, user = mail
    with factory() as client:
        assert client.put('/admin/mail/settings', headers=admin, json=BASE).status_code == 200
        response = client.post('/admin/mail/test', headers=admin)
        assert response.status_code == 409


def test_test_send_delivers_to_the_sender_address(mail):
    factory, dsn, env, admin, login, user = mail
    with FakeSMTPServer() as smtp:
        with factory() as client:
            body = {**BASE, 'port': smtp.port, 'enabled': True, 'confirm': 'etkinleştir'}
            assert client.put('/admin/mail/settings', headers=admin, json=body).status_code == 200
            response = client.post('/admin/mail/test', headers=admin)
            assert response.status_code == 200, response.text
            assert response.json()['status'] == 'sent'
            assert SECRET not in response.text
            assert len(smtp.messages) == 1
            assert smtp.recipients == ['bildirim@example.test']
            settings = client.get('/admin/mail/settings', headers=admin).json()['settings']
            assert settings['last_test_at'] is not None
            outbox = client.get('/admin/mail/outbox', headers=admin).json()['outbox']
            assert outbox[0]['status'] == 'sent' and outbox[0]['template'] == 'test_mail'


def test_test_send_failure_records_redacted_error(mail):
    factory, dsn, env, admin, login, user = mail
    with FakeSMTPServer(fail_auth=True) as smtp:
        with factory() as client:
            body = {**BASE, 'port': smtp.port, 'username': 'mailer', 'enabled': True,
                    'confirm': 'etkinleştir'}
            client.put('/admin/mail/settings', headers=admin, json=body)
            response = client.post('/admin/mail/test', headers=admin)
            assert response.status_code == 503
            assert SECRET not in response.text
            settings = client.get('/admin/mail/settings', headers=admin).json()['settings']
            assert settings['last_error'].startswith('auth_failed')
            assert SECRET not in (settings['last_error'] or '')


def test_outbox_listing_filters_by_status(mail):
    factory, dsn, env, admin, login, user = mail
    insert_outbox(dsn, 'failed', key='list-failed', subject='Başarısız ileti')
    insert_outbox(dsn, 'pending', key='list-pending', subject='Bekleyen ileti')
    with factory() as client:
        everything = client.get('/admin/mail/outbox', headers=admin).json()['outbox']
        assert {row['status'] for row in everything} >= {'failed', 'pending'}
        failed = client.get('/admin/mail/outbox?status=failed', headers=admin).json()['outbox']
        assert failed and all(row['status'] == 'failed' for row in failed)
        assert all('body_text' not in row for row in everything)
        assert client.get('/admin/mail/outbox?status=bogus', headers=admin).status_code == 422


def test_retry_only_accepts_failed_or_suppressed(mail):
    factory, dsn, env, admin, login, user = mail
    failed = insert_outbox(dsn, 'failed', key='retry-failed')
    sent = insert_outbox(dsn, 'sent', key='retry-sent')
    with factory() as client:
        assert client.post('/admin/mail/outbox/%s/retry' % failed,
                           headers=admin).status_code == 200
        assert client.post('/admin/mail/outbox/%s/retry' % sent,
                           headers=admin).status_code == 409
        assert client.post('/admin/mail/outbox/not-a-uuid/retry',
                           headers=admin).status_code == 404
        row = client.get('/admin/mail/outbox?status=pending', headers=admin).json()['outbox']
        assert any(item['id'] == failed and item['attempts'] == 0 for item in row)


def test_events_endpoint_reports_lifecycle(mail):
    factory, dsn, env, admin, login, user = mail
    with FakeSMTPServer() as smtp:
        with factory() as client:
            body = {**BASE, 'port': smtp.port, 'enabled': True, 'confirm': 'etkinleştir'}
            client.put('/admin/mail/settings', headers=admin, json=body)
            client.post('/admin/mail/test', headers=admin)
            events = client.get('/admin/mail/events', headers=admin).json()['events']
            names = {item['event'] for item in events}
            assert 'enqueued' in names and 'sent' in names
            assert client.get('/admin/mail/events?limit=1', headers=admin).status_code == 200
            assert client.get('/admin/mail/events?limit=0', headers=admin).status_code == 422


def test_preferences_roundtrip(mail):
    factory, dsn, env, admin, login, user = mail
    with factory() as client:
        defaults = client.get('/admin/mail/preferences', headers=admin).json()['preferences']
        assert defaults == {'critical': True, 'warning_digest': True, 'backup': True,
                            'waf': True, 'digest_interval_minutes': 60, 'notify_to': ''}
        updated = client.put('/admin/mail/preferences', headers=admin, json={
            'critical': False, 'warning_digest': True, 'backup': False, 'waf': True,
            'digest_interval_minutes': 120})
        assert updated.status_code == 200
        current = client.get('/admin/mail/preferences', headers=admin).json()['preferences']
        assert current['critical'] is False and current['backup'] is False
        assert current['digest_interval_minutes'] == 120
        assert client.put('/admin/mail/preferences', headers=admin,
                          json={'digest_interval_minutes': 5}).status_code == 422


def test_health_endpoint_exposes_queue_without_secret(mail):
    factory, dsn, env, admin, login, user = mail
    insert_outbox(dsn, 'pending', key='health-pending')
    with factory() as client:
        response = client.get('/admin/mail/health', headers=admin)
        assert response.status_code == 200
        body = response.json()
        assert body['queue']['pending'] >= 1
        assert body['secret_configured'] is True
        assert SECRET not in response.text



def test_notify_recipients_roundtrip_and_kept_when_omitted(mail):
    factory, dsn, env, admin, login, user = mail
    with factory() as client:
        base = {'critical': True, 'warning_digest': True, 'backup': True, 'waf': True,
                'digest_interval_minutes': 60}
        ok = client.put('/admin/mail/preferences', headers=admin,
                        json=dict(base, notify_to=' Ops@Example.test , ikinci@example.test,ops@example.test '))
        assert ok.status_code == 200, ok.text
        prefs = client.get('/admin/mail/preferences', headers=admin).json()['preferences']
        assert prefs['notify_to'] == 'Ops@Example.test, ikinci@example.test'
        # An older client saving without the field must not clear it.
        assert client.put('/admin/mail/preferences', headers=admin, json=base).status_code == 200
        prefs = client.get('/admin/mail/preferences', headers=admin).json()['preferences']
        assert prefs['notify_to'] == 'Ops@Example.test, ikinci@example.test'
        bad = client.put('/admin/mail/preferences', headers=admin,
                         json=dict(base, notify_to='kotu adres\r\nBcc: x@y.z'))
        assert bad.status_code == 422
        many = ','.join('a%d@example.test' % i for i in range(11))
        assert client.put('/admin/mail/preferences', headers=admin,
                          json=dict(base, notify_to=many)).status_code == 422
