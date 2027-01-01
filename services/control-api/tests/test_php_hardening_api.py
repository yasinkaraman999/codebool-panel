"""PHP hardening API: read, superadmin override, 409/422 gates and storage."""
from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app import create_app
from database import connect
from identity import PASSWORDS, digest

AUTH = {'Authorization': 'Bearer ' + 't' * 48}


class Helper:
    def __init__(self):
        self.calls = []
        self.fail = None

    def __call__(self, verb, site_id=None, timeout=120):
        self.calls.append((verb, site_id))
        if self.fail and self.fail == verb:
            raise RuntimeError('helper failed')
        if verb == 'apply':
            return {'status': 'ready', 'site': site_id}
        if verb == 'show':
            return {'status': 'ok', 'unit_active': True, 'memory_current': 1048576,
                    'pids_current': 2, 'cpu_usage_usec': 1234}
        if verb == 'storage':
            return {'status': 'ok', 'bytes': 2048, 'files': 3}
        if verb == 'composer-status':
            return {'status': 'ok', 'available': True, 'version': 'Composer 2.11.2',
                    'cache_bytes': 1024, 'quota_mb': 256, 'scripts': False}
        return {'status': 'ok'}


@pytest.fixture
def php_context(tmp_path, pg_dsn):
    token = tmp_path / 'token'
    token.write_text('t' * 48)
    helper = Helper()
    app = create_app(token, runner=lambda *a: {}, dsn=pg_dsn, legacy_enabled=True,
                     php_helper=helper, storage_helper=helper)
    site_id = str(uuid4())
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO sites(id,domain,runtime,ram_mb,cpu_millis,kind,profile,state)"
                   " VALUES(%s,'api-php.test','php-fpm',128,250,'php','micro','ready')",
                   (site_id,))
        db.execute("INSERT INTO site_php_settings(site_id,max_children,memory_limit_mb,"
                   "upload_max_filesize_mb,post_max_size_mb,tasks_max,cpu_millis,memory_max_mb)"
                   " VALUES(%s,4,256,8,10,32,250,512)", (site_id,))
        db.execute("INSERT INTO site_storage(site_id,path,quota_mb) VALUES(%s,%s,512)",
                   (site_id, f"/home/ks{site_id.replace('-', '')[:18]}/storage"))
    with TestClient(app, client=('127.0.0.1', 50000)) as client:
        yield client, helper, site_id, pg_dsn


def test_get_returns_effective_and_live_php(php_context):
    client, helper, site_id, _ = php_context
    response = client.get(f'/sites/{site_id}/php', headers=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert body['settings']['memory_limit_mb'] == 256
    assert body['defaults']['max_children'] == 4
    assert body['live']['unit_active'] is True
    assert body['storage']['bytes'] == 0
    assert body['composer']['available'] is True
    assert body['editable'] is True
    assert ('show', site_id) in helper.calls


def test_superadmin_override_persists_and_applies(php_context):
    client, helper, site_id, dsn = php_context
    current = client.get(f'/sites/{site_id}/php', headers=AUTH).json()
    response = client.put(f'/sites/{site_id}/php', headers=AUTH, json={
        'max_children': 6, 'memory_limit_mb': 384, 'composer_scripts': True,
        'version': current['version'],
    })
    assert response.status_code == 200, response.text
    assert response.json()['settings']['max_children'] == 6
    assert ('apply', site_id) in helper.calls
    with connect(dsn) as db:
        row = db.execute('SELECT max_children,memory_limit_mb,composer_scripts,overridden_by'
                         ' FROM site_php_settings WHERE site_id=%s', (site_id,)).fetchone()
    assert row['max_children'] == 6 and row['memory_limit_mb'] == 384
    assert row['composer_scripts'] is True
    assert row['overridden_by'] is None  # legacy superadmin has no users row


def test_override_validation_and_version_conflict(php_context):
    client, helper, site_id, _ = php_context
    current = client.get(f'/sites/{site_id}/php', headers=AUTH).json()
    assert client.put(f'/sites/{site_id}/php', headers=AUTH,
                      json={'cpu_millis': 5000}).status_code == 422
    assert client.put(f'/sites/{site_id}/php', headers=AUTH,
                      json={'request_terminate_timeout': 10}).status_code == 422
    stale = client.put(f'/sites/{site_id}/php', headers=AUTH,
                       json={'max_children': 5, 'version': '2000-01-01T00:00:00'})
    assert stale.status_code == 409
    assert current['version'] is not None


def test_override_rejected_while_job_is_open(php_context):
    client, helper, site_id, dsn = php_context
    with connect(dsn) as db:
        db.execute("INSERT INTO jobs(id,operation,status,site_id)"
                   " VALUES(%s,'provision-site','running',%s)", (str(uuid4()), site_id))
    response = client.put(f'/sites/{site_id}/php', headers=AUTH, json={'max_children': 5})
    assert response.status_code == 409


def test_helper_failure_rolls_back_the_row(php_context):
    client, helper, site_id, dsn = php_context
    helper.fail = 'apply'
    response = client.put(f'/sites/{site_id}/php', headers=AUTH, json={'max_children': 7})
    assert response.status_code == 502
    with connect(dsn) as db:
        assert db.execute('SELECT max_children FROM site_php_settings WHERE site_id=%s',
                          (site_id,)).fetchone()['max_children'] == 4


def test_customer_can_read_but_not_override(php_context):
    client, helper, site_id, dsn = php_context
    with connect(dsn) as db:
        reseller = str(uuid4())
        customer = str(uuid4())
        db.execute("INSERT INTO users(id,username,password_hash,role) VALUES(%s,'reseller-x',%s,'reseller')",
                   (reseller, PASSWORDS.hash('x' * 16)))
        db.execute("INSERT INTO users(id,username,password_hash,role,reseller_id)"
                   " VALUES(%s,'customer-x',%s,'customer',%s)",
                   (customer, PASSWORDS.hash('y' * 16), reseller))
        db.execute('UPDATE sites SET owner_id=%s WHERE id=%s', (customer, site_id))
        db.execute("INSERT INTO sessions(token_hash,user_id,expires_at)"
                   " VALUES(%s,%s,now()+interval '1 hour')", (digest('c' * 48), customer))
    headers = {'Authorization': 'Bearer ' + 'c' * 48}
    assert client.get(f'/sites/{site_id}/php', headers=headers).status_code == 200
    assert client.put(f'/sites/{site_id}/php', headers=headers,
                      json={'max_children': 5}).status_code == 403


def test_storage_measure_reads_and_caches(php_context):
    client, helper, site_id, dsn = php_context
    response = client.get(f'/sites/{site_id}/storage', headers=AUTH)
    assert response.status_code == 200
    assert response.json()['bytes'] == 2048
    assert response.json()['files'] == 3
    assert response.json()['quota_mb'] == 512
    measured = client.post(f'/sites/{site_id}/storage/measure', headers=AUTH)
    assert measured.status_code == 200
    assert measured.json()['bytes'] == 2048
    assert measured.json()['used_percent'] == 0.0
    with connect(dsn) as db:
        assert db.execute('SELECT bytes FROM site_storage WHERE site_id=%s',
                          (site_id,)).fetchone()['bytes'] == 2048


def test_storage_is_visible_to_the_owner_and_its_reseller_only(php_context):
    client, helper, site_id, dsn = php_context
    ids = {name: str(uuid4()) for name in ('res-a', 'res-b', 'cust-a', 'cust-b')}
    with connect(dsn) as db:
        for name, identifier in ids.items():
            reseller = ids['res-' + name[-1]] if name.startswith('cust') else None
            db.execute('INSERT INTO users(id,username,password_hash,role,reseller_id)'
                       ' VALUES(%s,%s,%s,%s,%s)',
                       (identifier, name, PASSWORDS.hash('x' * 16),
                        'customer' if reseller else 'reseller', reseller))
            db.execute("INSERT INTO sessions(token_hash,user_id,expires_at)"
                       " VALUES(%s,%s,now()+interval '1 hour')", (digest(name * 8), identifier))
        db.execute('UPDATE sites SET owner_id=%s WHERE id=%s', (ids['cust-a'], site_id))
    for name, expected in (('cust-a', 200), ('res-a', 200), ('cust-b', 404), ('res-b', 404)):
        headers = {'Authorization': 'Bearer ' + name * 8}
        assert client.get(f'/sites/{site_id}/storage', headers=headers).status_code == expected, name
        assert client.post(f'/sites/{site_id}/storage/measure',
                           headers=headers).status_code == expected, name
