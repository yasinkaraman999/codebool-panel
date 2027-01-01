"""DB-backed tests for TOTP enrollment, step-up, policy, recovery and audit."""
import json
import os
import re
import secrets
import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from admin import bootstrap
from app import create_app
from auth_2fa import PENDING_SECONDS, prune_audit, totp
from database import connect
from identity import PASSWORDS

ORIGIN = 'http://127.0.0.1:18880'


def headers(client):
    return {'Origin': ORIGIN, 'X-CSRF-Token': client.cookies['control_csrf']}


@pytest.fixture
def panel(tmp_path, pg_dsn):
    key = tmp_path / 'totp.key'
    key.write_bytes(secrets.token_bytes(32))
    os.chmod(key, 0o600)
    password = secrets.token_urlsafe(24)
    with connect(pg_dsn) as db:
        bootstrap(db, 'admin', password)
    app = create_app(dsn=pg_dsn, twofa_key=str(key), runner=lambda *args: {'ok': True})
    with TestClient(app, base_url=ORIGIN, client=('127.0.0.1', 50000)) as client:
        client.get('/browser/session')
        yield client, password, str(key)


def login(client, username, password):
    return client.post('/browser/login', json={'username': username, 'password': password}, headers=headers(client))


def add_user(dsn, username, password, role='superadmin'):
    with connect(dsn) as db:
        db.execute("INSERT INTO users(id,username,password_hash,role) VALUES(%s,%s,%s,%s)",
                   (str(uuid4()), username, PASSWORDS.hash(password), role))


def enroll(client):
    setup = client.post('/auth/2fa/setup', json={}, headers=headers(client))
    assert setup.status_code == 200, setup.text
    data = setup.json()
    confirmed = client.post('/browser/2fa/confirm', json={'code': totp(data['secret'])}, headers=headers(client))
    assert confirmed.status_code == 200, confirmed.text
    return data['secret'], confirmed.json()['recovery_codes']


def next_step_code(dsn, secret):
    with connect(dsn) as db:
        last = db.execute('SELECT last_step FROM user_totp').fetchone()['last_step']
    return totp(secret, at=(last + 1) * 30)


def step_up(client, dsn, secret):
    return client.post('/browser/2fa/verify', json={'code': next_step_code(dsn, secret)},
                       headers=headers(client))


def test_enrollment_step_up_replay_and_no_plaintext(panel, pg_dsn):
    client, password, key = panel
    assert login(client, 'admin', password).json().get('mfa_required') is None
    assert client.get('/auth/me').status_code == 200

    setup = client.post('/auth/2fa/setup', json={}, headers=headers(client))
    assert setup.status_code == 200
    data = setup.json()
    assert re.fullmatch(r'[A-Z2-7]{32}', data['secret'])
    assert data['uri'].startswith('otpauth://totp/') and data['secret'] in data['uri']
    assert data['qr_svg'].startswith('<svg')
    assert data['expires_in'] == PENDING_SECONDS == 1800

    with connect(pg_dsn) as db:
        row = db.execute('SELECT * FROM user_totp').fetchone()
        assert row['secret'].startswith('v1.') and data['secret'] not in row['secret']
        assert row['confirmed_at'] is None

    confirmed = client.post('/browser/2fa/confirm', json={'code': totp(data['secret'])}, headers=headers(client))
    assert confirmed.status_code == 200
    codes = confirmed.json()['recovery_codes']
    assert len(codes) == 10

    client.post('/browser/logout', headers=headers(client))
    pending_response = login(client, 'admin', password)
    pending = pending_response.json()
    assert pending['mfa_required'] is True and pending['mfa_stage'] == 'pending'
    assert 'Max-Age=1800' in pending_response.headers['set-cookie']
    assert client.get('/browser/session').json()['mfa_stage'] == 'pending'
    assert client.get('/auth/me').status_code == 401
    assert client.get('/sites').status_code == 401

    wrong = totp(data['secret'], at=time.time() - 120)
    assert client.post('/browser/2fa/verify', json={'code': wrong}, headers=headers(client)).status_code == 401
    with connect(pg_dsn) as db:
        assert db.execute('SELECT failure_count FROM user_totp').fetchone()['failure_count'] == 1

    good = next_step_code(pg_dsn, data['secret'])
    assert client.post('/browser/2fa/verify', json={'code': good}, headers=headers(client)).status_code == 200
    assert client.get('/auth/me').status_code == 200
    # Same code again must be rejected as a replay, not accepted.
    assert client.post('/browser/2fa/verify', json={'code': good}, headers=headers(client)).status_code == 409
    client.post('/browser/logout', headers=headers(client))
    login(client, 'admin', password)
    assert client.post('/browser/2fa/verify', json={'code': good}, headers=headers(client)).status_code == 401

    with connect(pg_dsn) as db:
        events = db.execute('SELECT type,meta::text AS meta FROM auth_events').fetchall()
        blob = json.dumps(events)
        assert data['secret'] not in blob and codes[0].replace('-', '') not in blob
        assert password not in blob
        assert db.execute("SELECT count(*)::int AS n FROM auth_events WHERE type='2fa_replay_blocked'").fetchone()['n'] >= 1


def test_lockout_and_recovery_single_use(panel, pg_dsn):
    client, password, _ = panel
    login(client, 'admin', password)
    secret, codes = enroll(client)

    client.post('/browser/logout', headers=headers(client))
    assert login(client, 'admin', password).json()['mfa_required'] is True
    bad = '000000' if totp(secret, at=time.time() - 120) != '000000' else '111111'
    statuses = [client.post('/browser/2fa/verify', json={'code': bad}, headers=headers(client)).status_code
                for _ in range(6)]
    assert statuses[:5] == [401] * 5 and statuses[5] == 429
    with connect(pg_dsn) as db:
        row = db.execute('SELECT failure_count, locked_until FROM user_totp').fetchone()
        assert row['failure_count'] >= 5 and row['locked_until'] is not None
        assert db.execute("SELECT count(*)::int AS n FROM auth_events WHERE type='2fa_locked'").fetchone()['n'] >= 1

    # Recovery is the escape hatch: it stays usable during a TOTP lockout.
    first = client.post('/browser/2fa/recovery', json={'code': codes[0]}, headers=headers(client))
    assert first.status_code == 200
    assert client.get('/auth/me').status_code == 200
    with connect(pg_dsn) as db:
        assert db.execute('SELECT count(*)::int AS n FROM user_recovery_codes WHERE used_at IS NOT NULL').fetchone()['n'] == 1

    client.post('/browser/logout', headers=headers(client))
    login(client, 'admin', password)
    assert client.post('/browser/2fa/recovery', json={'code': codes[0]}, headers=headers(client)).status_code == 401
    assert client.post('/browser/2fa/recovery', json={'code': codes[1]}, headers=headers(client)).status_code == 200


def test_expired_lock_gives_a_full_new_round(panel, pg_dsn):
    client, password, _ = panel
    login(client, 'admin', password)
    secret, _ = enroll(client)
    client.post('/browser/logout', headers=headers(client))
    login(client, 'admin', password)
    bad = '000000' if totp(secret, at=time.time() - 120) != '000000' else '111111'

    def verify():
        return client.post('/browser/2fa/verify', json={'code': bad},
                           headers=headers(client)).status_code
    assert [verify() for _ in range(6)] == [401] * 5 + [429]
    with connect(pg_dsn) as db:
        db.execute("UPDATE user_totp SET locked_until=now()-interval '1 second'")
        db.execute('DELETE FROM auth_limits')
    assert verify() == 401
    with connect(pg_dsn) as db:
        row = db.execute('SELECT failure_count, locked_until FROM user_totp').fetchone()
    assert row['failure_count'] == 1 and row['locked_until'] is None
    assert [verify() for _ in range(5)] == [401] * 4 + [429]


def test_policy_required_enroll_flow_disable_and_reset(panel, pg_dsn):
    client, password, _ = panel
    login(client, 'admin', password)
    assert client.put('/admin/2fa/policy', json={'role': 'superadmin', 'mode': 'required'},
                      headers=headers(client)).status_code == 409
    secret, _ = enroll(client)
    assert client.put('/admin/2fa/policy', json={'role': 'superadmin', 'mode': 'required'},
                      headers=headers(client)).status_code == 200
    # Requiring 2FA revokes password-only sessions, including the requester's.
    assert client.get('/auth/me').status_code == 401

    add_user(pg_dsn, 'second', password)
    pending = login(client, 'second', password).json()
    assert pending['mfa_stage'] == 'enroll'
    assert client.get('/auth/me').status_code == 401
    setup = client.post('/auth/2fa/setup', json={}, headers=headers(client))
    assert setup.status_code == 200
    second_secret = setup.json()['secret']
    assert client.post('/browser/2fa/confirm', json={'code': totp(second_secret)},
                       headers=headers(client)).status_code == 200
    assert client.get('/auth/me').status_code == 200

    client.post('/browser/logout', headers=headers(client))
    login(client, 'admin', password)
    assert step_up(client, pg_dsn, secret).status_code == 200
    assert client.post('/browser/2fa/disable',
                       json={'password': password, 'code': totp(secret), 'confirm': 'admin'},
                       headers=headers(client)).status_code == 409

    assert client.put('/admin/2fa/policy', json={'role': 'superadmin', 'mode': 'optional'},
                      headers=headers(client)).status_code == 200
    assert client.post('/browser/2fa/disable',
                       json={'password': password, 'code': totp(secret), 'confirm': 'nope'},
                       headers=headers(client)).status_code == 422
    assert client.post('/browser/2fa/disable',
                       json={'password': 'wrong-password', 'code': totp(secret), 'confirm': 'admin'},
                       headers=headers(client)).status_code == 401
    assert client.post('/browser/2fa/disable',
                       json={'password': password, 'code': totp(secret), 'confirm': 'admin'},
                       headers=headers(client)).status_code == 200
    assert client.get('/auth/2fa/status').json()['enrolled'] is False
    client.post('/browser/logout', headers=headers(client))
    assert login(client, 'admin', password).json().get('mfa_required') is None

    # Admin reset is superadmin-only, refuses self, and clears a target factor.
    login(client, 'admin', password)
    second_id = client.get('/admin/2fa/users').json()['users'][1]['id']
    assert client.post('/admin/users/%s/2fa/reset' % second_id, headers=headers(client)).status_code == 200
    assert client.post('/admin/users/%s/2fa/reset' % second_id, headers=headers(client)).status_code == 200
    me_id = client.get('/auth/me').json()['id']
    assert client.post('/admin/users/%s/2fa/reset' % me_id, headers=headers(client)).status_code == 409
    assert client.post('/admin/users/does-not-exist/2fa/reset', headers=headers(client)).status_code == 404


def test_csrf_rbac_and_anonymous(panel, pg_dsn):
    client, password, _ = panel
    assert client.post('/auth/2fa/setup', json={}).status_code == 401
    login(client, 'admin', password)
    token = client.cookies['control_csrf']
    assert client.post('/auth/2fa/setup', json={}, headers={'Origin': ORIGIN}).status_code == 403
    assert client.post('/auth/2fa/setup', json={}, headers={'Origin': 'http://evil.invalid',
                                                              'X-CSRF-Token': token}).status_code == 403
    assert client.post('/auth/2fa/setup', json={}, headers={'Origin': ORIGIN,
                                                            'X-CSRF-Token': 'wrong'}).status_code == 403

    add_user(pg_dsn, 'operator', password, role='reseller')
    client.post('/browser/logout', headers=headers(client))
    login(client, 'operator', password)
    assert client.get('/admin/audit').status_code == 403
    assert client.get('/admin/2fa/users').status_code == 403
    assert client.put('/admin/2fa/policy', json={'role': 'reseller', 'mode': 'optional'},
                      headers=headers(client)).status_code == 403


def test_audit_filters_sources_and_retention(panel, pg_dsn):
    client, password, _ = panel
    login(client, 'admin', password)
    assert login(client, 'admin', 'wrong-password').status_code == 401
    client.post('/auth/2fa/setup', json={}, headers=headers(client))
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO waf_events(mode,rule_id,uri,host,count) "
                   "VALUES('active','942100','/x?token=secret','evil.test',3)")
        db.execute("INSERT INTO mail_events(event,detail) VALUES('sent','{\"to\":\"a@b.c\"}')")
        db.execute("INSERT INTO auth_events(user_id,username,type,ip,created_at) "
                   "VALUES(NULL,'olduser','login_success','127.0.0.1',now()-interval '200 days')")
        prune_audit(db)
        assert db.execute("SELECT count(*)::int AS n FROM auth_events WHERE username='olduser'").fetchone()['n'] == 0

    response = client.get('/admin/audit?page=1&limit=10')
    assert response.status_code == 200
    body = response.json()
    assert body['retention_days'] == 180 and body['page'] == 1
    assert body['total'] >= 3
    sources = {event['source'] for event in body['events']}
    assert {'auth', 'waf', 'mail'} <= sources
    mail = next(event for event in body['events'] if event['source'] == 'mail')
    assert mail['meta'] == {} and 'a@b.c' not in json.dumps(body)
    waf = next(event for event in body['events'] if event['source'] == 'waf')
    assert 'secret' not in json.dumps(waf)

    only_auth = client.get('/admin/audit?actor=admin&type=login').json()
    assert only_auth['total'] >= 2
    assert all(event['source'] == 'auth' and event['actor'] == 'admin' for event in only_auth['events'])
    assert client.get('/admin/audit?type=2fa_').json()['total'] >= 1
    today = time.strftime('%Y-%m-%d')
    assert client.get('/admin/audit?from=%s&to=%s' % (today, today)).status_code == 200
    assert client.get('/admin/audit?from=not-a-date').status_code == 422
    assert client.get('/admin/audit?page=9999').json()['events'] == []


def test_verify_rate_limit_counter(panel, pg_dsn):
    client, password, _ = panel
    login(client, 'admin', password)
    secret, _ = enroll(client)
    client.post('/browser/logout', headers=headers(client))
    login(client, 'admin', password)
    bad = '000000' if totp(secret, at=time.time() - 120) != '000000' else '111111'
    for _ in range(11):
        client.post('/browser/2fa/verify', json={'code': bad}, headers=headers(client))
    with connect(pg_dsn) as db:
        row = db.execute('SELECT attempts FROM auth_limits').fetchone()
        assert row is not None and row['attempts'] >= 11
    assert client.post('/browser/2fa/verify', json={'code': bad}, headers=headers(client)).status_code == 429
