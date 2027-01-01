"""Per-site PHP version API: validation, plan gates, RBAC and rollback."""
from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

import php_version_api as api
from app import create_app
from database import connect
from identity import PASSWORDS

PW = 'CorrectHorseBatteryStaple'


class Helper:
    def __init__(self):
        self.calls = []
        self.fail_switch = False

    def __call__(self, verb, site_id=None, timeout=120):
        self.calls.append((verb, site_id, timeout))
        if verb == 'switch-version' and self.fail_switch:
            raise RuntimeError('helper failed')
        if verb == 'switch-version':
            return {'status': 'ready', 'from': '8.3', 'to': '8.4',
                    'health': {'http': True, 'version': '8.4.0',
                               'process_version': '8.4'}}
        if verb == 'show':
            return {'status': 'ok', 'unit_active': True, 'php_version': '8.3'}
        if verb == 'storage':
            return {'status': 'ok', 'bytes': 0, 'files': 0}
        if verb == 'composer-status':
            return {'status': 'ok', 'available': True}
        return {'status': 'ok'}

    def verbs(self):
        return [verb for verb, _, _ in self.calls]


MODULES = {
    '7.4': [{'name': 'json', 'version': '7.4.0', 'enabled': True},
            {'name': 'mcrypt', 'version': '1.0', 'enabled': True}],
    '8.3': [{'name': 'json', 'version': '8.3.0', 'enabled': True},
            {'name': 'sodium', 'version': '2.0', 'enabled': True}],
    '8.4': [{'name': 'json', 'version': '8.4.0', 'enabled': True},
            {'name': 'sodium', 'version': '2.0', 'enabled': True}],
}


@pytest.fixture
def phpver(phpver_dsn, tmp_path, monkeypatch):
    api.clear_caches()
    monkeypatch.setattr(api, 'discover_installed', lambda: ['8.3', '8.4'])
    monkeypatch.setattr(api, '_probe_extensions',
                        lambda version: [dict(item) for item in MODULES.get(version, [])])
    token = tmp_path / 'token'
    token.write_text('t' * 48)
    helper = Helper()
    app = create_app(str(token), runner=lambda *a: {}, dsn=phpver_dsn,
                     legacy_enabled=True, php_helper=helper, storage_helper=helper)
    site_id = str(uuid4())
    sub_id = str(uuid4())
    with connect(phpver_dsn) as db:
        encoded = PASSWORDS.hash(PW)
        db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                   "('u-root','root',%s,'superadmin')", (encoded,))
        db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                   "('u-r1','r1',%s,'reseller')", (encoded,))
        db.execute("INSERT INTO users(id,username,password_hash,role,reseller_id) VALUES"
                   "('u-c1','c1',%s,'customer','u-r1')", (encoded,))
        db.execute('INSERT INTO subscriptions(id,owner_user_id,reseller_id,plan_key,limits)'
                   " VALUES(%s,'u-c1','u-r1','micro',%s)",
                   (sub_id, '{"php_versions":["8.3","8.4"]}'))
        db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,"
                   "kind,profile,state,subscription_id)"
                   " VALUES(%s,'phpver.test','php-fpm','u-c1',128,250,'php',"
                   "'micro','ready',%s)", (site_id, sub_id))
        db.execute("INSERT INTO site_php_settings(site_id,max_children,memory_limit_mb,"
                   "upload_max_filesize_mb,post_max_size_mb,tasks_max,cpu_millis,"
                   "memory_max_mb,php_version,php_version_previous)"
                   " VALUES(%s,4,256,8,10,32,250,512,'8.3','8.3')", (site_id,))
    with TestClient(app, client=('127.0.0.1', 50000)) as client:
        def headers(name):
            response = client.post('/auth/login', json={'username': name, 'password': PW})
            assert response.status_code == 200, response.text
            return {'Authorization': 'Bearer ' + response.json()['access_token']}

        auth = {name: headers(name) for name in ('root', 'r1', 'c1')}
        yield client, auth, helper, site_id, phpver_dsn, sub_id
    api.clear_caches()


def body(version, **extra):
    payload = {'version': version, 'confirm': version}
    payload.update(extra)
    return payload


def test_get_exposes_version_matrix_and_extensions(phpver):
    client, auth, helper, site_id, _, _ = phpver
    response = client.get(f'/sites/{site_id}/php', headers=auth['root'])
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload['php_version'] == '8.3'
    assert payload['handler'] == 'fpm'
    assert payload['php_version_previous'] == '8.3'
    assert len(payload['available_versions']) == 10
    assert payload['available_versions'][-1]['version'] == '8.5'
    assert payload['available_versions'][-1]['installed'] is False
    assert payload['extensions_by_version']['8.4'][0]['name'] == 'json'
    assert payload['limits']['memory_limit_mb'] == 256
    assert payload['switch_allowed'] is True
    assert ('show', site_id, 120) in helper.calls


def test_get_is_readable_by_customer_but_switch_is_not(phpver):
    client, auth, _, site_id, _, _ = phpver
    assert client.get(f'/sites/{site_id}/php', headers=auth['c1']).status_code == 200
    assert client.get(f'/sites/{site_id}/php',
                      headers=auth['c1']).json()['switch_allowed'] is False
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['c1'],
                           json=body('8.4'))
    assert response.status_code == 403


def test_switch_success_persists_job_and_audit(phpver):
    client, auth, helper, site_id, dsn, _ = phpver
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['root'],
                           json=body('8.4'))
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload['status'] == 'switched' and payload['php_version'] == '8.4'
    assert payload['health']['version'] == '8.4.0'
    assert ('switch-version', site_id, 180) in helper.calls
    with connect(dsn) as db:
        row = db.execute('SELECT php_version,php_version_previous'
                         ' FROM site_php_settings WHERE site_id=%s', (site_id,)).fetchone()
        assert row['php_version'] == '8.4' and row['php_version_previous'] == '8.3'
        job = db.execute("SELECT status,operation FROM jobs WHERE site_id=%s"
                         " AND operation='switch-php-version'", (site_id,)).fetchone()
        assert job['status'] == 'succeeded'
        event = db.execute('SELECT status,from_version,to_version'
                           ' FROM site_php_version_events WHERE site_id=%s',
                           (site_id,)).fetchone()
        assert event['status'] == 'succeeded'
        assert event['from_version'] == '8.3' and event['to_version'] == '8.4'


def test_switch_to_same_version_is_a_noop(phpver):
    client, auth, helper, site_id, dsn, _ = phpver
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['root'],
                           json=body('8.3'))
    assert response.status_code == 200 and response.json()['status'] == 'unchanged'
    assert 'switch-version' not in helper.verbs()
    with connect(dsn) as db:
        assert db.execute('SELECT php_version FROM site_php_settings WHERE site_id=%s',
                          (site_id,)).fetchone()['php_version'] == '8.3'


def test_switch_rejects_unsupported_version(phpver):
    client, auth, _, site_id, _, _ = phpver
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['root'],
                           json=body('9.0'))
    assert response.status_code == 422


def test_switch_rejects_uninstalled_version(phpver):
    client, auth, _, site_id, _, _ = phpver
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['root'],
                           json=body('8.5'))
    assert response.status_code == 422
    assert 'kurulu' in response.json()['detail']


def test_switch_rejects_plan_pinned_version(phpver):
    client, auth, _, site_id, dsn, sub_id = phpver
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=%s WHERE id=%s",
                   ('{"php_versions":["8.3"]}', sub_id))
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['root'],
                           json=body('8.4'))
    assert response.status_code == 422
    assert 'plan' in response.json()['detail']


def test_switch_rejects_container_site(phpver):
    client, auth, _, _, dsn, _ = phpver
    node_id = str(uuid4())
    with connect(dsn) as db:
        db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,"
                   "kind,profile,state) VALUES(%s,'nodever.test','docker','u-c1',"
                   "128,250,'node','micro','ready')", (node_id,))
    response = client.post(f'/sites/{node_id}/php/version', headers=auth['root'],
                           json=body('8.4'))
    assert response.status_code == 422
    assert 'Konteyner' in response.json()['detail']


def test_switch_requires_ready_site(phpver):
    client, auth, _, site_id, dsn, _ = phpver
    with connect(dsn) as db:
        db.execute("UPDATE sites SET state='failed' WHERE id=%s", (site_id,))
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['root'],
                           json=body('8.4'))
    assert response.status_code == 409


def test_switch_rejects_while_another_job_runs(phpver):
    client, auth, _, site_id, dsn, _ = phpver
    with connect(dsn) as db:
        db.execute("INSERT INTO jobs(id,operation,status,site_id)"
                   " VALUES(%s,'backup-run','running',%s)", (str(uuid4()), site_id))
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['root'],
                           json=body('8.4'))
    assert response.status_code == 409


def test_switch_confirm_must_match(phpver):
    client, auth, _, site_id, _, _ = phpver
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['root'],
                           json={'version': '8.4', 'confirm': '8.3'})
    assert response.status_code == 422


def test_switch_rejects_bad_extension_name(phpver):
    client, auth, _, site_id, _, _ = phpver
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['root'],
                           json=body('8.4', required_extensions=['../../etc/passwd']))
    assert response.status_code == 422


def test_switch_rejects_unknown_site(phpver):
    client, auth, _, _, _, _ = phpver
    response = client.post('/sites/' + str(uuid4()) + '/php/version',
                           headers=auth['root'], json=body('8.4'))
    assert response.status_code == 404


def test_switch_rejects_extra_body_fields(phpver):
    client, auth, _, site_id, _, _ = phpver
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['root'],
                           json={'version': '8.4', 'confirm': '8.4', 'command': 'reboot'})
    assert response.status_code == 422


def test_reseller_can_switch_a_visible_site(phpver):
    client, auth, helper, site_id, _, _ = phpver
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['r1'],
                           json=body('8.4'))
    assert response.status_code == 200, response.text
    assert ('switch-version', site_id, 180) in helper.calls


def test_helper_failure_rolls_back_the_row_and_audits(phpver):
    client, auth, helper, site_id, dsn, _ = phpver
    helper.fail_switch = True
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['root'],
                           json=body('8.4'))
    assert response.status_code == 502
    with connect(dsn) as db:
        row = db.execute('SELECT php_version,php_version_previous'
                         ' FROM site_php_settings WHERE site_id=%s', (site_id,)).fetchone()
        assert row['php_version'] == '8.3' and row['php_version_previous'] == '8.3'
        job = db.execute("SELECT status FROM jobs WHERE site_id=%s"
                         " AND operation='switch-php-version'", (site_id,)).fetchone()
        assert job['status'] == 'failed'
        event = db.execute('SELECT status FROM site_php_version_events'
                           ' WHERE site_id=%s', (site_id,)).fetchone()
        assert event['status'] == 'rolled_back'


def test_missing_required_extension_is_a_soft_warning(phpver):
    client, auth, helper, site_id, dsn, _ = phpver
    with connect(dsn) as db:
        db.execute("UPDATE site_php_settings SET php_version='7.4',"
                   " php_version_previous='7.4' WHERE site_id=%s", (site_id,))
    response = client.post(f'/sites/{site_id}/php/version', headers=auth['root'],
                           json=body('8.3', required_extensions=['mcrypt']))
    assert response.status_code == 200, response.text
    warnings = '\n'.join(response.json()['warnings'])
    assert 'mcrypt' in warnings
    with connect(dsn) as db:
        assert db.execute('SELECT php_version FROM site_php_settings WHERE site_id=%s',
                          (site_id,)).fetchone()['php_version'] == '8.3'


def test_admin_versions_requires_superadmin(phpver):
    client, auth, _, _, _, _ = phpver
    assert client.get('/admin/php/versions', headers=auth['r1']).status_code == 403


def test_admin_versions_lists_counts_and_eol(phpver):
    client, auth, _, site_id, _, _ = phpver
    response = client.get('/admin/php/versions', headers=auth['root'])
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload['default'] == '8.3'
    assert len(payload['versions']) == 10
    by_version = {item['version']: item for item in payload['versions']}
    assert by_version['8.1']['eol'] is True
    assert by_version['8.3']['site_count'] == 1
    assert by_version['8.4']['installed'] is True
    assert 'pool_count' in by_version['8.4']
