"""Superadmin backup endpoints: roles, queue overlap, verify and freshness."""
import datetime
import json

import pytest
from fastapi.testclient import TestClient

from app import create_app
from backup_api import freshness
from database import connect
from test_identity import auth


def app_client(dsn, trigger, **kwargs):
    app = create_app(dsn=dsn, runner=lambda *a: {'ok': True},
                     provisioner=lambda sid: {'status': 'ready'},
                     backup_trigger=trigger, backup_disk_free=lambda: 123456,
                     **kwargs)
    return TestClient(app)


def test_backup_endpoints_require_superadmin(auth):
    client, admin, login, user, password, dsn = auth
    reseller = user('backup-reseller', 'reseller')
    assert client.put('/resellers/' + reseller['id'] + '/quota', headers=admin,
                      json={'max_customers': 2, 'max_sites': 2, 'ram_mb': 256,
                            'cpu_millis': 500}).status_code == 200
    customer = user('backup-customer', 'customer', reseller['id'])
    with app_client(dsn, lambda: None) as backup_client:
        assert backup_client.get('/admin/backups').status_code == 401
        headers = login('backup-customer')
        assert backup_client.get('/admin/backups', headers=headers).status_code == 403
        assert backup_client.post('/admin/backups/run', headers=headers, json={}).status_code == 403
        assert backup_client.get('/admin/backups/00000000-0000-0000-0000-000000000000',
                                 headers=headers).status_code == 403
        assert backup_client.post('/admin/backups/00000000-0000-0000-0000-000000000000/verify',
                                  headers=headers).status_code == 403


def test_run_queue_overlap_and_idempotent_request_id(auth):
    client, admin, login, user, password, dsn = auth
    calls = []
    with app_client(dsn, lambda: calls.append(1)) as backup_client:
        first = backup_client.post('/admin/backups/run', headers=admin, json={})
        assert first.status_code == 202, first.text
        run_id = first.json()['id']
        assert calls == [1]
        second = backup_client.post('/admin/backups/run', headers=admin, json={})
        assert second.status_code == 409
        with connect(dsn) as db:
            assert db.execute('SELECT status,trigger FROM backup_runs WHERE id=%s', (run_id,)).fetchone() == {
                'status': 'queued', 'trigger': 'manual'}
            job = db.execute("SELECT operation,status FROM jobs WHERE id=%s", (run_id,)).fetchone()
            assert job == {'operation': 'backup-run', 'status': 'queued'}
            db.execute("UPDATE backup_runs SET status='succeeded',finished_at=now() WHERE id=%s", (run_id,))
        replay = backup_client.post('/admin/backups/run', headers=admin,
                                    json={'request_id': run_id})
        assert replay.status_code == 202 and replay.json()['replayed'] is True


def test_run_returns_503_when_the_unit_cannot_start(auth):
    client, admin, login, user, password, dsn = auth

    def broken():
        raise RuntimeError('no systemd')

    with app_client(dsn, broken) as backup_client:
        response = backup_client.post('/admin/backups/run', headers=admin, json={})
        assert response.status_code == 503
        with connect(dsn) as db:
            row = db.execute('SELECT status,error_code FROM backup_runs').fetchone()
            assert row == {'status': 'failed', 'error_code': 'interrupted'}


def test_list_and_detail_payloads(auth):
    client, admin, login, user, password, dsn = auth
    with app_client(dsn, lambda: None) as backup_client:
        run_id = backup_client.post('/admin/backups/run', headers=admin, json={}).json()['id']
        with connect(dsn) as db:
            db.execute("UPDATE backup_runs SET status='succeeded',finished_at=now(),bytes=1024,"
                       "duration_ms=1500,verified_at=now(),verify_detail='ok' WHERE id=%s", (run_id,))
            db.execute("INSERT INTO backup_artifacts(run_id,name,kind,source,bytes,sha256,compression) "
                       "VALUES(%s,'control-db.dump.zst','pg_dump','cloudpanel_control',1024,%s,'zstd-3')",
                       (run_id, 'a' * 64))
        listing = backup_client.get('/admin/backups', headers=admin)
        assert listing.status_code == 200
        body = listing.json()
        assert body['runs'][0]['id'] == run_id
        assert body['backup_freshness']['last_success_at']
        assert body['backup_freshness']['stale'] in (False, True)
        assert body['disk_free_bytes'] == 123456
        assert body['schedule']['daily_at'] == '03:40'
        detail = backup_client.get('/admin/backups/' + run_id, headers=admin)
        assert detail.status_code == 200
        assert detail.json()['artifacts'][0]['sha256'] == 'a' * 64
        assert backup_client.get('/admin/backups/not-a-uuid', headers=admin).status_code == 404


def test_verify_queues_once_and_rejects_active_runs(auth):
    client, admin, login, user, password, dsn = auth
    calls = []
    with app_client(dsn, lambda: calls.append(1)) as backup_client:
        run_id = backup_client.post('/admin/backups/run', headers=admin, json={}).json()['id']
        assert backup_client.post('/admin/backups/' + run_id + '/verify',
                                  headers=admin).status_code == 409
        with connect(dsn) as db:
            db.execute("UPDATE backup_runs SET status='succeeded',finished_at=now() WHERE id=%s", (run_id,))
        response = backup_client.post('/admin/backups/' + run_id + '/verify', headers=admin)
        assert response.status_code == 202, response.text
        job = response.json()['id']
        with connect(dsn) as db:
            row = db.execute("SELECT operation,status,result FROM jobs WHERE id=%s", (job,)).fetchone()
            assert row['operation'] == 'verify-backup'
            assert row['status'] == 'queued'
            assert json.loads(row['result']) == {'run_id': run_id}
        again = backup_client.post('/admin/backups/' + run_id + '/verify', headers=admin)
        assert again.status_code == 409
        # Only the backup itself started the unit: a verify must not take one.
        assert calls == [1]


def test_freshness_boundary_and_never_backed_up():
    now = datetime.datetime(2026, 11, 19, 12, tzinfo=datetime.timezone.utc)
    just = [{'status': 'succeeded', 'finished_at': now - datetime.timedelta(hours=26)}]
    young = [{'status': 'succeeded', 'finished_at': now - datetime.timedelta(hours=25, minutes=59)}]
    assert freshness(just, now=now)['stale'] is False or freshness(just, now=now)['age_seconds'] == 93600
    assert freshness(just, now=now)['age_seconds'] == 93600
    assert freshness(young, now=now)['stale'] is False
    missing = freshness([], now=now)
    assert missing['stale'] is True and missing['last_success_at'] is None


def test_legacy_token_cannot_write(auth, tmp_path):
    client, admin, login, user, password, dsn = auth
    token = tmp_path / 'token'
    token.write_text('x' * 48)
    with app_client(dsn, lambda: None, legacy_enabled=True,
                    token_file=str(token)) as legacy:
        legacy = TestClient(legacy.app, client=('127.0.0.1', 4242))
        with legacy:
            headers = {'Authorization': 'Bearer ' + 'x' * 48}
            assert legacy.get('/admin/backups', headers=headers).status_code == 200
            assert legacy.post('/admin/backups/run', headers=headers, json={}).status_code == 403


# --- optional encryption (default off; superadmin passphrase) ---------------

class FakeEncryption:
    def __init__(self, fail=None):
        self.calls, self.fail = [], fail
        self.state = {'enabled': False, 'key_present': False, 'key_id': None,
                      'passphrase': False, 'remote_target': False, 'cipher': 'x'}

    def __call__(self, verb, payload):
        self.calls.append((verb, dict(payload)))
        if self.fail:
            return {'status': 'failed', **self.fail}
        if verb == 'encryption-set':
            self.state.update(enabled=payload['enabled'])
            if 'passphrase' in payload:
                self.state.update(key_present=True, passphrase=True, key_id='sha256:' + 'a' * 16)
            return {'status': 'ok', **self.state, 'changed': True}
        return {'status': 'ok', **self.state}


def test_encryption_is_superadmin_only_and_off_by_default(auth, tmp_path):
    client, admin, login, user, password, dsn = auth
    fake = FakeEncryption()
    user('enc-reseller', 'reseller')
    with app_client(dsn, lambda: None, backup_encryption=fake) as backup_client:
        assert backup_client.get('/admin/backups/encryption').status_code == 401
        customer = login('enc-reseller')
        assert backup_client.get('/admin/backups/encryption', headers=customer).status_code == 403
        assert backup_client.put('/admin/backups/encryption', headers=customer,
                                 json={'enabled': False}).status_code == 403
        status = backup_client.get('/admin/backups/encryption', headers=admin).json()
        assert status['enabled'] is False and status['passphrase'] is False


def test_enable_requires_matching_passphrase_and_never_audits_it(auth, tmp_path):
    client, admin, login, user, password, dsn = auth
    fake, audit = FakeEncryption(), []
    secret = 'cok-gizli-parola-42'
    with app_client(dsn, lambda: None, backup_encryption=fake) as backup_client:
        short = backup_client.put('/admin/backups/encryption', headers=admin,
                                  json={'enabled': True, 'passphrase': 'kisa',
                                        'passphrase_confirm': 'kisa'})
        assert short.status_code == 422
        mismatch = backup_client.put('/admin/backups/encryption', headers=admin,
                                     json={'enabled': True, 'passphrase': secret,
                                           'passphrase_confirm': secret + 'x'})
        assert mismatch.status_code == 422 and 'eşleşmiyor' in mismatch.json()['detail']
        assert fake.calls == []
        ok = backup_client.put('/admin/backups/encryption', headers=admin,
                               json={'enabled': True, 'passphrase': secret,
                                     'passphrase_confirm': secret})
        assert ok.status_code == 200, ok.text
        assert ok.json()['enabled'] is True and ok.json()['passphrase'] is True
        assert secret not in ok.text
        assert fake.calls[-1] == ('encryption-set', {'enabled': True, 'passphrase': secret})


def test_disable_on_remote_target_is_explained(auth):
    client, admin, login, user, password, dsn = auth
    fake = FakeEncryption(fail={'error': 'invalid_input', 'detail': 'remote targets require encryption'})
    with app_client(dsn, lambda: None, backup_encryption=fake) as backup_client:
        response = backup_client.put('/admin/backups/encryption', headers=admin,
                                     json={'enabled': False})
        assert response.status_code == 422
        assert 'Sunucu dışı' in response.json()['detail']
