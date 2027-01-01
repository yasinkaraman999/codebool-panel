"""Notification e-mails against PostgreSQL: admin API, password secret, toggles,
master switch, dedupe, send-time cancel, billing hooks, scans and the
"Şifremi unuttum" flow."""
import json
import logging
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import mailer
import notifications as notify
from app import create_app
from database import connect
from identity import PASSWORDS, verify
from test_billing_api import DAY0, bill, enable, invoices, make_sub, pay  # noqa: F401

SECRET = 'Gizli-SMTP-uygulama-sifresi-42'
PW = 'CorrectHorseBatteryStaple'
ORIGIN = 'http://127.0.0.1:18880'


class FakeHelper:
    """Stands in for the root helper: writes the env file like it does."""

    def __init__(self, path):
        self.path = path
        self.calls = []

    def __call__(self, verb, payload=None):
        self.calls.append(verb)
        lines = [l for l in (self.path.read_text().splitlines() if self.path.exists() else [])
                 if not l.startswith('SMTP_PASSWORD=')]
        if verb == 'set':
            lines.append('SMTP_PASSWORD=' + payload['password'])
        self.path.write_text('\n'.join(lines) + '\n')
        self.path.chmod(0o600)
        return {'password_set': verb == 'set'}


@pytest.fixture
def nt(pg_dsn, tmp_path, monkeypatch):
    monkeypatch.setenv('CONTROL_BROWSER_ORIGINS', ORIGIN + ',https://panel.example.test')
    env = tmp_path / 'smtp.env'
    env.write_text('SMTP_USER=\n')
    env.chmod(0o600)
    helper = FakeHelper(env)
    app = create_app(dsn=pg_dsn, runner=lambda *a: {'ok': True}, provisioner=lambda sid: {'status': 'ready'},
                     mail_env_path=str(env), smtp_secret_helper=helper)
    encoded = PASSWORDS.hash(PW)
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO users(id,username,password_hash,role) VALUES('u-root','root',%s,'superadmin')",
                   (encoded,))
        db.execute("INSERT INTO users(id,username,password_hash,role,email,contact_name) VALUES"
                   "('u-cust','ayse',%s,'customer','ayse@example.test','Ayşe'),"
                   "('u-noml','nomail',%s,'customer',NULL,NULL)", (encoded, encoded))
    with TestClient(app, base_url=ORIGIN) as client:
        token = client.post('/auth/login', json={'username': 'root', 'password': PW}).json()['access_token']
        yield client, {'Authorization': 'Bearer ' + token}, pg_dsn, env, helper


def outbox(dsn, type_key=None):
    with connect(dsn) as db:
        if type_key:
            return db.execute("SELECT * FROM mail_outbox WHERE payload_json->>'type'=%s ORDER BY created_at",
                              (type_key,)).fetchall()
        return db.execute('SELECT * FROM mail_outbox ORDER BY created_at').fetchall()


def master(dsn, on=True):
    with connect(dsn) as db:
        db.execute("UPDATE mail_settings SET host='127.0.0.1',port=2525,mode='plain',"
                   "from_addr='bildirim@example.test',enabled=%s WHERE id", (on,))
        db.execute("UPDATE notification_settings SET panel_url='https://panel.example.test'")


def dump(dsn):
    with connect(dsn) as db:
        parts = []
        for table in ('mail_settings', 'mail_events', 'mail_outbox', 'notification_settings', 'auth_events',
                      'subscription_events'):
            parts.extend(json.dumps(r, default=str) for r in db.execute('SELECT * FROM ' + table).fetchall())
        return '\n'.join(parts)


# ------------------------------------------------------------------ admin API

def test_routes_are_superadmin_only(nt):
    client, root, dsn, env, helper = nt
    cust = client.post('/auth/login', json={'username': 'ayse', 'password': PW}).json()['access_token']
    headers = {'Authorization': 'Bearer ' + cust}
    assert client.get('/admin/notifications').status_code == 401
    for method, path, body in (('get', '/admin/notifications', None),
                               ('put', '/admin/notifications/password', {'password': 'x'}),
                               ('put', '/admin/notifications/types', {}),
                               ('post', '/admin/notifications/test', {}),
                               ('get', '/admin/notifications/preview/welcome', None)):
        kwargs = {'headers': headers}
        if body is not None:
            kwargs['json'] = body
        assert getattr(client, method)(path, **kwargs).status_code == 403, path
    assert helper.calls == []


def test_password_is_write_only_never_stored_returned_or_logged(nt, caplog):
    client, root, dsn, env, helper = nt
    caplog.set_level(logging.DEBUG)
    state = client.get('/admin/notifications', headers=root).json()
    assert state['smtp']['password_set'] is False and 'password' not in state['smtp']
    r = client.put('/admin/notifications/password', headers=root, json={'password': SECRET})
    assert r.status_code == 200 and r.json() == {'password_set': True}
    assert helper.calls == ['set'] and ('SMTP_PASSWORD=' + SECRET) in env.read_text()
    state = client.get('/admin/notifications', headers=root)
    assert state.json()['smtp']['password_set'] is True and SECRET not in state.text
    assert SECRET not in dump(dsn)
    assert SECRET not in caplog.text
    bad = client.put('/admin/notifications/password', headers=root, json={'password': ' x'})
    assert bad.status_code == 422 and ' x' not in bad.text
    # Validation errors never echo the input.
    assert SECRET not in client.put('/admin/notifications/password', headers=root,
                                    json={'password': SECRET, 'extra': 1}).text
    cleared = client.delete('/admin/notifications/password', headers=root)
    assert cleared.json() == {'password_set': False} and 'SMTP_PASSWORD' not in env.read_text()


def test_master_switch_needs_password_when_authenticating(nt):
    client, root, dsn, env, helper = nt
    body = {'host': 'smtp.gmail.com', 'port': 587, 'mode': 'starttls', 'username': 'info@example.test',
            'from_addr': 'info@example.test', 'from_name': 'Codebool', 'reply_to': '', 'tls_verify': True,
            'enabled': True}
    r = client.put('/admin/notifications/smtp', headers=root, json=body)
    assert r.status_code == 409
    saved = client.put('/admin/notifications/smtp', headers=root, json=dict(body, enabled=False))
    assert saved.status_code == 200 and saved.json()['smtp']['host'] == 'smtp.gmail.com'
    assert client.put('/admin/notifications/smtp', headers=root,
                      json=dict(body, enabled=False, from_name='password=hunter2')).status_code == 422
    client.put('/admin/notifications/password', headers=root, json={'password': SECRET})
    on = client.put('/admin/notifications/smtp', headers=root, json=body)
    assert on.status_code == 200 and on.json()['smtp']['enabled'] is True
    client.delete('/admin/notifications/password', headers=root)
    assert client.get('/admin/notifications', headers=root).json()['smtp']['enabled'] is False


def test_types_tunables_recipients_and_preview(nt):
    client, root, dsn, env, helper = nt
    state = client.get('/admin/notifications', headers=root).json()
    types = {t['key']: t for t in state['types']}
    assert types['invoice_new']['enabled'] and not types['op_payment']['enabled']
    assert state['settings']['panel_url_effective'] == 'https://panel.example.test'
    r = client.put('/admin/notifications/types', headers=root, json={
        'types': {'invoice_new': False, 'op_payment': True}, 'due_reminder_days': 5,
        'quota_threshold_pct': 80, 'digest_time': '07:30',
        'operator_recipients': 'ops@example.test, ikinci@example.test'})
    assert r.status_code == 200, r.text
    out = r.json()
    types = {t['key']: t['enabled'] for t in out['types']}
    assert types['invoice_new'] is False and types['op_payment'] is True
    assert out['settings']['due_reminder_days'] == 5 and out['settings']['digest_time'] == '07:30'
    assert out['settings']['operator_recipients'] == 'ops@example.test, ikinci@example.test'
    assert client.put('/admin/notifications/types', headers=root, json={'types': {'nope': True}}).status_code == 422
    assert client.put('/admin/notifications/types', headers=root,
                      json={'operator_recipients': 'a@b.c\r\nBcc: x@y.z'}).status_code == 422
    assert client.put('/admin/notifications/types', headers=root,
                      json={'panel_url': 'http://insecure.test'}).status_code == 422
    preview = client.get('/admin/notifications/preview/invoice_due', headers=root).json()
    assert 'hatırlatması' in preview['subject'] and preview['text']
    html = client.get('/admin/notifications/preview/welcome.html', headers=root)
    assert html.status_code == 200 and html.text.startswith('<!doctype html>')
    assert "script-src 'self'" in html.headers['content-security-policy']
    assert client.get('/admin/notifications/preview/nope', headers=root).status_code == 404


def test_test_mail_works_while_master_is_off(nt):
    from mail_fake_smtp import FakeSMTPServer
    client, root, dsn, env, helper = nt
    with FakeSMTPServer() as smtp:
        with connect(dsn) as db:
            db.execute("UPDATE mail_settings SET host='127.0.0.1',port=%s,mode='plain',"
                       "from_addr='bildirim@example.test',enabled=false WHERE id", (smtp.port,))
        r = client.post('/admin/notifications/test', headers=root, json={'to': 'ops@example.test'})
        assert r.status_code == 200, r.text
        assert len(smtp.messages) == 1
    assert outbox(dsn) == []  # outside the queue


# ------------------------------------------------- toggles, master, dedupe

def test_emit_respects_master_type_and_dedupe(nt):
    client, root, dsn, env, helper = nt
    with connect(dsn) as db:
        assert notify.emit_customer(db, 'resumed', 'u-cust', {'hostname': 'a.test'}, 'k-1') == 'off'
    assert outbox(dsn) == []
    master(dsn)
    with connect(dsn) as db:
        assert notify.emit_customer(db, 'resumed', 'u-cust', {'hostname': 'a.test'}, 'k-1') == 'pending'
        assert notify.emit_customer(db, 'resumed', 'u-cust', {'hostname': 'a.test'}, 'k-1') == 'duplicate'
        assert notify.emit_customer(db, 'resumed', 'u-noml', {'hostname': 'a.test'}, 'k-2') == 'no_address'
        db.execute("UPDATE notification_types SET enabled=false WHERE key='resumed'")
        assert notify.emit_customer(db, 'resumed', 'u-cust', {'hostname': 'a.test'}, 'k-3') == 'off'
    rows = outbox(dsn, 'resumed')
    assert len(rows) == 1 and rows[0]['to'] == 'ayse@example.test'


def test_type_switched_off_after_queueing_is_cancelled_at_send(nt):
    client, root, dsn, env, helper = nt
    master(dsn)
    with connect(dsn) as db:
        notify.emit_customer(db, 'suspended', 'u-cust', {'hostname': 'a.test', 'source': 'manual'}, 'k-s')
        db.execute("UPDATE notification_types SET enabled=false WHERE key='suspended'")
    engine = mailer.Mailer(lambda: connect(dsn), env_path=env)
    with connect(dsn) as db:
        claimed = engine.claim(db)
    assert [engine.process(row) for row in claimed] == ['cancelled']
    row = outbox(dsn, 'suspended')[0]
    assert row['status'] == 'cancelled' and row['last_error'] == 'type_disabled'


def test_operator_types_gate_legacy_alert_mail(nt):
    client, root, dsn, env, helper = nt
    master(dsn)
    with connect(dsn) as db:
        db.execute("UPDATE notification_types SET enabled=false WHERE key IN ('op_critical','op_disk','op_backup')")
        db.execute("INSERT INTO alerts(fingerprint,rule,severity,status,scope,summary) VALUES"
                   "('aaaaaaaaaaaaaaaa','service_down','critical','open','host','nginx down'),"
                   "('bbbbbbbbbbbbbbbb','disk_used','critical','open','host','disk %96')")
    engine = mailer.Mailer(lambda: connect(dsn), env_path=env)
    mailer.notify_from_state(lambda: connect(dsn), engine)
    assert outbox(dsn) == []
    with connect(dsn) as db:
        db.execute("UPDATE notification_types SET enabled=true WHERE key='op_disk'")
    mailer.notify_from_state(lambda: connect(dsn), engine)
    rows = outbox(dsn)
    assert len(rows) == 1 and rows[0]['payload_json']['type'] == 'op_disk'


# --------------------------------------------------------- billing hooks

def test_billing_cycle_enqueues_the_right_customer_mails_once(bill):
    client, headers, dsn, clock, applier, app = bill
    with connect(dsn) as db:
        db.execute("UPDATE users SET email='c1@example.test' WHERE id='u-c1'")
        db.execute("UPDATE notification_types SET enabled=true WHERE key='op_payment'")
        db.execute("UPDATE mail_preferences SET notify_to='ops@example.test'")
    master(dsn)
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'mail.example.test')
    due = DAY0 + timedelta(days=10)
    enable(client, headers, sid, due)
    clock.today = due - timedelta(days=7)
    app.state.billing_run()
    app.state.billing_run()
    clock.today = due + timedelta(days=3)
    app.state.billing_run()
    clock.today = due + timedelta(days=7)
    app.state.billing_run()
    inv = invoices(client, headers)['invoices'][0]
    assert pay(client, headers, inv['id'], '120').status_code == 201
    types = [r['payload_json']['type'] for r in outbox(dsn)]
    for key in ('invoice_new', 'invoice_overdue', 'suspended', 'payment_received', 'resumed', 'op_payment'):
        assert types.count(key) == 1, (key, types)
    new = outbox(dsn, 'invoice_new')[0]
    assert new['to'] == 'c1@example.test' and 'CB-2026-000001' in new['subject']
    assert 'TR00' in new['body_text'] and outbox(dsn, 'op_payment')[0]['to'] == 'ops@example.test'
    assert 'Ödenmemiş ödeme bildirimi' in outbox(dsn, 'suspended')[0]['body_text']


def test_due_reminder_and_quota_scans_are_idempotent(bill):
    client, headers, dsn, clock, applier, app = bill
    with connect(dsn) as db:
        db.execute("UPDATE users SET email='c1@example.test' WHERE id='u-c1'")
    master(dsn)
    with connect(dsn) as db:  # scans never look before `since`
        db.execute("UPDATE notification_settings SET since=now()-interval '30 days'")
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'scan.example.test')
    today = notify.local_now().date()
    with connect(dsn) as db:
        db.execute("INSERT INTO invoices(number,kind,subscription_id,customer_id,currency,subtotal,total,status,"
                   "issued_at,due_at) VALUES('CB-2026-000900','manual',%s,'u-c1','TRY',10,10,'unpaid',"
                   "now()-interval '10 days',%s)", (sid, today + timedelta(days=2)))
        db.execute("INSERT INTO alerts(fingerprint,rule,severity,status,scope,summary,detail,value,threshold)"
                   " VALUES('cccccccccccccccc','disk_quota','warning','open','global','Disk kotası %%90',"
                   " %s::jsonb,92,90)", (json.dumps({'subscription_id': sid, 'level': 90,
                                                     'used_bytes': 92 * 1048576, 'limit_mb': 100}),))
    connector = lambda: connect(dsn)  # noqa: E731
    first = notify.scan(connector, heavy=False)
    notify.scan(connector, heavy=False)
    assert first['enabled'] and len(outbox(dsn, 'invoice_due')) == 1
    assert len(outbox(dsn, 'quota_warning')) == 1
    assert '2 gün' in outbox(dsn, 'invoice_due')[0]['subject']


# ------------------------------------------------------------ reset flow

def browser(client):
    client.get('/browser/session')
    return {'Origin': ORIGIN, 'X-CSRF-Token': client.cookies['control_csrf']}


def test_reset_request_never_reveals_accounts(nt):
    client, root, dsn, env, helper = nt
    master(dsn)
    h = browser(client)
    known = client.post('/browser/password-reset/request', headers=h, json={'identifier': 'ayse'})
    unknown = client.post('/browser/password-reset/request', headers=h, json={'identifier': 'kimse'})
    nomail = client.post('/browser/password-reset/request', headers=h, json={'identifier': 'nomail'})
    assert known.status_code == unknown.status_code == nomail.status_code == 200
    assert known.json() == unknown.json() == nomail.json()
    rows = outbox(dsn, 'password_reset')
    assert len(rows) == 1 and rows[0]['to'] == 'ayse@example.test'
    assert 'https://panel.example.test/#reset=' in rows[0]['body_text']
    with connect(dsn) as db:
        tokens = db.execute('SELECT * FROM password_reset_tokens').fetchall()
    assert len(tokens) == 1 and len(tokens[0]['token_hash']) == 64
    assert tokens[0]['token_hash'] not in rows[0]['body_text']
    # CSRF/origin are required even without a session.
    assert client.post('/browser/password-reset/request', json={'identifier': 'ayse'}).status_code == 403


def test_reset_request_is_rate_limited_per_identifier_silently(nt):
    client, root, dsn, env, helper = nt
    master(dsn)
    h = browser(client)
    for _ in range(5):
        assert client.post('/browser/password-reset/request', headers=h,
                           json={'identifier': 'ayse@example.test'}).status_code == 200
    assert len(outbox(dsn, 'password_reset')) <= 3


def test_reset_token_is_single_use_expires_and_ends_sessions(nt):
    client, root, dsn, env, helper = nt
    master(dsn)
    with connect(dsn) as db:
        token, _ = notify.create_token(db, 'u-cust', 'reset', timedelta(minutes=30))
        old, _ = notify.create_token(db, 'u-noml', 'reset', timedelta(minutes=30))
        db.execute("UPDATE password_reset_tokens SET expires_at=now()-interval '1 second' WHERE token_hash=%s",
                   (notify.token_hash(old),))
    login = client.post('/auth/login', json={'username': 'ayse', 'password': PW})
    session = {'Authorization': 'Bearer ' + login.json()['access_token']}
    h = browser(client)
    new = 'Yepyeni-Parola-2026!'
    weak = client.post('/browser/password-reset/confirm', headers=h, json={'token': token, 'password': 'ayse-1234567890'})
    assert weak.status_code == 422
    ok = client.post('/browser/password-reset/confirm', headers=h, json={'token': token, 'password': new})
    assert ok.status_code == 204
    with connect(dsn) as db:
        assert verify(db.execute("SELECT password_hash FROM users WHERE id='u-cust'").fetchone()['password_hash'], new)
    assert client.get('/auth/me', headers=session).status_code == 401
    again = client.post('/browser/password-reset/confirm', headers=h, json={'token': token, 'password': new + 'x'})
    assert again.status_code == 400
    expired = client.post('/browser/password-reset/confirm', headers=h, json={'token': old, 'password': new})
    assert expired.status_code == 400
    assert client.post('/auth/login', json={'username': 'ayse', 'password': new}).status_code == 200
    assert token not in dump(dsn) and new not in dump(dsn)


def test_reset_mail_is_cancelled_after_the_link_expires(nt):
    client, root, dsn, env, helper = nt
    master(dsn)
    with connect(dsn) as db:
        notify.send_password_reset(db, {'id': 'u-cust'})
        db.execute("UPDATE mail_outbox SET payload_json=jsonb_set(payload_json,'{expires_at}',"
                   "to_jsonb((now()-interval '1 minute')::text))")
    engine = mailer.Mailer(lambda: connect(dsn), env_path=env)
    with connect(dsn) as db:
        claimed = engine.claim(db)
    assert [engine.process(row) for row in claimed] == ['cancelled']


def test_welcome_mail_has_set_password_link_once(nt):
    client, root, dsn, env, helper = nt
    master(dsn)
    connector = lambda: connect(dsn)  # noqa: E731
    with connect(dsn) as db:
        db.execute("UPDATE notification_settings SET since=now()-interval '1 hour'")
    notify.scan(connector, heavy=False)
    notify.scan(connector, heavy=False)
    rows = outbox(dsn, 'welcome')
    assert len(rows) == 1 and rows[0]['to'] == 'ayse@example.test'
    assert '#reset=' in rows[0]['body_text'] and PW not in rows[0]['body_text']
    with connect(dsn) as db:
        assert db.execute("SELECT purpose FROM password_reset_tokens WHERE user_id='u-cust'").fetchone()['purpose'] == 'welcome'
