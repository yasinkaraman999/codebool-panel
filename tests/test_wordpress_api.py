"""WordPress router contract: detection, install, update, scan, staging, RBAC.

The router is mounted on a throwaway FastAPI app. The domain loader, repository,
root helper, database helper and provisioner are injected, so the full matrix
runs without PostgreSQL, WP-CLI or root. Secrets are asserted absent from every
stored operation, audit record and error body.
"""
from __future__ import annotations

import datetime
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'services' / 'control-api'))

import pytest
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from wordpress_api import WpError, install_wordpress

D1 = '11111111-1111-4111-8111-111111111111'
D2 = '22222222-2222-4222-8222-222222222222'
S1 = 'aaaaaaaa-1111-4111-8111-111111111111'
S2 = 'bbbbbbbb-2222-4222-8222-222222222222'
SUB = 'cccccccc-3333-4333-8333-333333333333'

USERS = {
    'root': {'id': 'u-root', 'role': 'superadmin'},
    'r1': {'id': 'u-r1', 'role': 'reseller', 'reseller_id': None},
    'c1': {'id': 'u-c1', 'role': 'customer', 'reseller_id': 'u-r1'},
    'c2': {'id': 'u-c2', 'role': 'customer', 'reseller_id': 'u-r2'},
}
NOW = datetime.datetime(2026, 11, 21, 12, 0, tzinfo=datetime.timezone.utc)


def domain_row(domain_id=D1, site_id=S1, **overrides):
    data = {
        'domain_id': domain_id, 'hostname': 'shop.example.test', 'site_id': site_id,
        'domain_kind': 'primary', 'domain_status': 'active', 'kind': 'php',
        'state': 'ready', 'profile': 'micro', 'owner_id': 'u-c1',
        'reseller_id': 'u-r1', 'subscription_id': SUB,
        'site_subscription_id': SUB, 'owner_user_id': 'u-c1',
        'plan_limits': {'max_sites': 4, 'max_subdomains': 4},
        'primary_hostname': 'example.test', 'subscription_status': 'active',
    }
    data.update(overrides)
    return data


ROWS = {D1: domain_row(), D2: domain_row(D2, S2, hostname='blog.example.test',
                                        owner_id='u-c2', reseller_id='u-r2',
                                        owner_user_id='u-c2')}


class FakeRepo:
    def __init__(self):
        self.wp = {}
        self.scans = []
        self.saved = []
        self.ops = []
        self.db_rows = []
        self.capacity = None
        self.host = {'ram_mb': 0, 'cpu_millis': 0}
        self.taken = False
        self.created = []
        self.statuses = []
        self.usage = []

    def wordpress(self, site_id):
        return self.wp.get(str(site_id))

    def last_scan(self, site_id):
        rows = [item for item in self.scans if item['site_id'] == str(site_id)]
        return rows[-1] if rows else None

    def save_wordpress(self, site_id, domain_id, **kwargs):
        self.saved.append({'site_id': str(site_id), 'domain_id': domain_id, **kwargs})
        row = dict(self.wp.get(str(site_id)) or {})
        row.update(kwargs, site_id=str(site_id), domain_id=domain_id)
        self.wp[str(site_id)] = row

    def save_scan(self, site_id, domain_id, score, findings, summary, actor):
        self.scans.append({'site_id': str(site_id), 'domain_id': domain_id,
                           'score': score, 'findings': findings,
                           'summary': summary, 'created_by': actor})

    def operation(self, site_id, domain_id, kind, status, actor, *, dry_run=False,
                  log_tail=None, detail=None):
        self.ops.append({'site_id': str(site_id), 'domain_id': domain_id,
                         'type': kind, 'status': status, 'dry_run': dry_run,
                         'log_tail': log_tail, 'detail': detail or {},
                         'actor': actor})
        return str(len(self.ops))

    def databases(self, site_id):
        return list(self.db_rows)

    def staging_capacity(self, subscription_id):
        if self.capacity is not None:
            return self.capacity
        return {'limits': {'max_sites': 4, 'max_subdomains': 4}, 'status': 'active',
                'sites_used': 1, 'subdomains_used': 0,
                'owner_role': 'customer', 'owner_enabled': True,
                'reseller_enabled': True}

    def host_capacity(self):
        return self.host

    def hostname_taken(self, hostname, subscription_id=None):
        return self.taken

    def create_staging(self, **kwargs):
        self.created.append(kwargs)
        return 'dddddddd-4444-4444-8444-444444444444'

    def set_staging_status(self, site_id, domain_id, status, detail=None):
        self.statuses.append({'site_id': site_id, 'domain_id': domain_id,
                              'status': status, 'detail': detail})

    def bump_usage(self, subscription_id):
        self.usage.append(str(subscription_id))


class FakeHelper:
    def __init__(self):
        self.calls = []
        self.responses = {}
        self.errors = {}

    def __call__(self, action, payload, timeout=None):
        self.calls.append({'action': action, 'payload': dict(payload), 'timeout': timeout})
        if action in self.errors:
            raise WpError(self.errors[action])
        return dict(self.responses.get(action, {'status': 'ok', 'detected': False}))

    def actions(self):
        return [call['action'] for call in self.calls]


class FakeDB:
    def __init__(self):
        self.calls = []
        self.fail = None

    def __call__(self, action, site_id, name=None, username=None, password=None):
        self.calls.append({'action': action, 'site_id': site_id, 'name': name,
                           'username': username, 'password': password})
        if self.fail:
            return self.fail
        return None


def authenticate(x_user: str = Header(default='')):
    user = USERS.get(x_user)
    if not user:
        raise HTTPException(401, 'Authentication required')
    return user


def headers(user):
    return {'x-user': user}


@pytest.fixture
def panel():
    repo = FakeRepo()
    helper = FakeHelper()
    db = FakeDB()
    provisioned = []
    audits = []

    def provisioner(site_id):
        provisioned.append(str(site_id))
        return {'status': 'ready'}

    app = FastAPI()
    hosts = []
    app.state.dns_ensure_host = lambda parent, name: hosts.append((parent, name)) or 'created'
    install_wordpress(app, None, authenticate,
                      load_domain=lambda domain_id, user: ROWS.get(str(domain_id)),
                      helper=helper, database_helper=db, provisioner=provisioner,
                      audit=lambda row, user, event, detail: audits.append((event, detail)),
                      repository=repo, clock=lambda: NOW)
    return {'client': TestClient(app), 'repo': repo, 'helper': helper, 'db': db,
            'provisioned': provisioned, 'audits': audits, 'hosts': hosts}


def installed(repo, site_id=S1):
    repo.wp[str(site_id)] = {
        'site_id': str(site_id), 'domain_id': D1, 'detected': True,
        'version': '6.8.2', 'locale': 'en_US',
        'admin_url': 'https://shop.example.test/wp-admin/', 'last_scan': None}


def live_status(version='6.8.2'):
    return {
        'status': 'ok', 'detected': True, 'installed': True, 'version': version,
        'locale': 'tr_TR', 'site_url': 'https://shop.example.test',
        'admin_url': 'https://shop.example.test/wp-admin/', 'docroot': '/home/ks/htdocs',
        'php_version': '8.3.36', 'wpcli_version': '2.12.0', 'eol': False,
        'core': {'update_available': True, 'update_version': '6.9'},
        'plugins': [{'slug': 'akismet', 'name': 'Akismet', 'version': '5.3',
                     'status': 'active', 'update': True, 'update_version': '5.4'}],
        'themes': [], 'db_size_bytes': 2048,
    }


# ------------------------------------------------------------------ GET / status


def test_get_unsupported_runtime_is_reported_without_helper(panel):
    ROWS[D1]['kind'] = 'node'
    try:
        response = panel['client'].get('/domains/%s/wordpress' % D1, headers=headers('root'))
    finally:
        ROWS[D1]['kind'] = 'php'
    assert response.status_code == 200
    body = response.json()
    assert body['supported'] is False and body['detected'] is False
    assert 'reason' in body
    assert panel['helper'].calls == []


def test_get_live_status_is_mapped_and_saved(panel):
    panel['helper'].responses['status'] = live_status()
    body = panel['client'].get('/domains/%s/wordpress' % D1,
                               headers=headers('root')).json()
    assert body['detected'] and body['version'] == '6.8.2'
    assert body['locale'] == 'tr_TR'
    assert body['core']['update_version'] == '6.9'
    assert body['plugins'][0]['slug'] == 'akismet'
    assert body['db_size_bytes'] == 2048
    assert body['live'] is True and body['error'] is None
    assert panel['repo'].saved[-1]['version'] == '6.8.2'


def test_get_falls_back_to_stored_row_when_helper_has_no_site(panel):
    installed(panel['repo'])
    panel['helper'].errors['status'] = 'not_found'
    body = panel['client'].get('/domains/%s/wordpress' % D1,
                               headers=headers('c1')).json()
    assert body['detected'] is True and body['version'] == '6.8.2'
    assert body['live'] is False
    assert body['error'] is None


def test_get_helper_timeout_is_visible_but_not_fatal(panel):
    installed(panel['repo'])
    panel['helper'].errors['status'] = 'timeout'
    body = panel['client'].get('/domains/%s/wordpress' % D1,
                               headers=headers('root')).json()
    assert body['error'] == 'timeout'
    assert body['detected'] is True


def test_get_last_scan_is_returned(panel):
    installed(panel['repo'])
    panel['repo'].scans.append({'site_id': S1, 'domain_id': D1, 'score': 76,
                                'findings': [{'id': 'x'}],
                                'summary': {'score': 76, 'findings': [{'id': 'x'}]},
                                'created_at': NOW})
    panel['helper'].errors['status'] = 'not_found'
    body = panel['client'].get('/domains/%s/wordpress' % D1,
                               headers=headers('root')).json()
    assert body['security']['score'] == 76
    assert body['last_scan']['score'] == 76
    assert body['last_scan']['checked_at'] == '2026-11-21T12:00:00Z'


# --------------------------------------------------------------------- RBAC read


def test_customer_reads_own_domain_only(panel):
    installed(panel['repo'])
    panel['helper'].errors['status'] = 'not_found'
    own = panel['client'].get('/domains/%s/wordpress' % D1, headers=headers('c1'))
    other = panel['client'].get('/domains/%s/wordpress' % D2, headers=headers('c1'))
    assert own.status_code == 200
    assert other.status_code == 404
    assert own.json()['capabilities']['install'] is False
    assert own.json()['capabilities']['update_core'] is False


def test_customer_capabilities_are_plugins_and_themes_only(panel):
    installed(panel['repo'])
    panel['helper'].errors['status'] = 'not_found'
    caps = panel['client'].get('/domains/%s/wordpress' % D1,
                               headers=headers('c1')).json()['capabilities']
    assert caps['update'] is True
    assert caps['scan'] is True and caps['backup'] is True
    assert caps['customer_update_scope'] == 'plugins_themes'
    assert caps['clone_staging'] is False


def test_reseller_reads_and_manages_own_subscription(panel):
    installed(panel['repo'])
    panel['helper'].errors['status'] = 'not_found'
    caps = panel['client'].get('/domains/%s/wordpress' % D1,
                               headers=headers('r1')).json()['capabilities']
    assert caps['install'] is False  # already installed
    assert caps['update_core'] is True and caps['clone_staging'] is True


def test_anonymous_is_401(panel):
    assert panel['client'].get('/domains/%s/wordpress' % D1).status_code == 401


# ------------------------------------------------------------------- install


# --------------------------------------------------------------------- update


def test_customer_cannot_update_core(panel):
    installed(panel['repo'])
    response = panel['client'].post('/domains/%s/wordpress/update' % D1,
                                    headers=headers('c1'),
                                    json={'targets': 'core'})
    assert response.status_code == 403
    assert 'update' not in panel['helper'].actions()


def test_customer_plugin_update_forces_backup(panel):
    installed(panel['repo'])
    panel['helper'].responses['update'] = {'status': 'ok', 'after': {'version': '6.8.2'},
                                           'backup': {'backup_id': 'b1'},
                                           'health': {'ok': True, 'http_code': '200'}}
    response = panel['client'].post('/domains/%s/wordpress/update' % D1,
                                    headers=headers('c1'),
                                    json={'targets': 'plugins', 'create_backup': False})
    assert response.status_code == 200
    payload = panel['helper'].calls[-1]['payload']
    assert payload['create_backup'] is True and payload['dry_run'] is False


def test_reseller_cannot_disable_backup(panel):
    installed(panel['repo'])
    panel['helper'].responses['update'] = {'status': 'ok', 'after': {'version': '6.9'},
                                           'health': {'ok': True}}
    response = panel['client'].post('/domains/%s/wordpress/update' % D1,
                                    headers=headers('r1'),
                                    json={'targets': 'plugins', 'create_backup': False})
    assert response.status_code == 200
    assert panel['helper'].calls[-1]['payload']['create_backup'] is True


def test_dry_run_skips_backup_and_core_is_allowed_for_reseller(panel):
    installed(panel['repo'])
    panel['helper'].responses['update'] = {'status': 'ok', 'dry_run': True,
                                           'after': {'version': '6.8.2'}}
    response = panel['client'].post('/domains/%s/wordpress/update' % D1,
                                    headers=headers('r1'),
                                    json={'targets': 'core', 'dry_run': True})
    assert response.status_code == 200
    payload = panel['helper'].calls[-1]['payload']
    assert payload['dry_run'] is True and payload['create_backup'] is False
    assert panel['repo'].ops[-1]['dry_run'] is True


@pytest.mark.parametrize('body', [
    {'targets': 'plugins', 'slugs': ['../etc/passwd']},
    {'targets': 'all', 'slugs': ['akismet']},
    {'targets': 'database'},
])
def test_update_rejects_invalid_targets_or_slugs(panel, body):
    installed(panel['repo'])
    response = panel['client'].post('/domains/%s/wordpress/update' % D1,
                                    headers=headers('root'), json=body)
    assert response.status_code == 422
    assert panel['helper'].calls == []


def test_update_requires_installed_wordpress(panel):
    response = panel['client'].post('/domains/%s/wordpress/update' % D1,
                                    headers=headers('root'), json={'targets': 'plugins'})
    assert response.status_code == 409


def test_update_success_saves_new_version(panel):
    installed(panel['repo'])
    panel['helper'].responses['update'] = {
        'status': 'ok', 'after': {'version': '6.9'}, 'before': {'version': '6.8.2'},
        'backup': {'backup_id': '20261121T120000Z-pre-wp'},
        'health': {'ok': True, 'http_code': '200'}, 'verified': True}
    response = panel['client'].post('/domains/%s/wordpress/update' % D1,
                                    headers=headers('root'), json={'targets': 'core'})
    assert response.status_code == 200
    assert response.json()['after']['version'] == '6.9'
    assert panel['repo'].wp[S1]['version'] == '6.9'
    assert panel['repo'].ops[-1]['status'] == 'ok'


def test_update_timeout_maps_to_504(panel):
    installed(panel['repo'])
    panel['helper'].errors['update'] = 'timeout'
    response = panel['client'].post('/domains/%s/wordpress/update' % D1,
                                    headers=headers('root'), json={'targets': 'plugins'})
    assert response.status_code == 504
    assert panel['repo'].ops[-1]['status'] == 'failed'


def test_rolled_back_update_reports_backup_and_health(panel):
    installed(panel['repo'])
    panel['helper'].errors['update'] = 'rolled_back'
    response = panel['client'].post('/domains/%s/wordpress/update' % D1,
                                    headers=headers('root'), json={'targets': 'plugins'})
    assert response.status_code == 502
    assert response.json()['detail']['code'] == 'rolled_back'
    assert panel['repo'].ops[-1]['status'] == 'rolled_back'


def test_busy_helper_maps_to_409(panel):
    installed(panel['repo'])
    panel['helper'].errors['update'] = 'busy'
    response = panel['client'].post('/domains/%s/wordpress/update' % D1,
                                    headers=headers('root'), json={'targets': 'plugins'})
    assert response.status_code == 409


# ----------------------------------------------------------------------- scan


def test_scan_persists_summary_and_findings(panel):
    panel['helper'].responses['scan'] = {
        'status': 'ok',
        'summary': {'score': 61, 'version': '6.4.1', 'counts': {'high': 2},
                    'findings': [{'id': 'core_eol', 'severity': 'high'}]},
        'findings': [{'id': 'core_eol', 'severity': 'high'}]}
    response = panel['client'].post('/domains/%s/wordpress/scan' % D1,
                                    headers=headers('c1'))
    assert response.status_code == 200
    body = response.json()
    assert body['score'] == 61
    assert panel['repo'].scans[-1]['score'] == 61
    assert panel['repo'].scans[-1]['created_by'] == 'u-c1'
    assert panel['repo'].saved[-1]['last_scan']['score'] == 61
    assert panel['repo'].ops[-1]['type'] == 'scan'


def test_scan_failure_is_recorded(panel):
    panel['helper'].errors['scan'] = 'failed'
    response = panel['client'].post('/domains/%s/wordpress/scan' % D1,
                                    headers=headers('root'))
    assert response.status_code == 502
    assert [op['status'] for op in panel['repo'].ops] == ['running', 'failed']


# --------------------------------------------------------------------- backup


def test_backup_returns_digests_without_secrets(panel):
    installed(panel['repo'])
    panel['helper'].responses['backup'] = {
        'status': 'ok', 'backup_id': '20261121T120000Z-pre-wp', 'bytes': 1234,
        'files_sha256': 'a' * 64, 'db_sha256': 'b' * 64}
    response = panel['client'].post('/domains/%s/wordpress/backup' % D1,
                                    headers=headers('root'))
    assert response.status_code == 200
    assert response.json()['backup_id'].endswith('pre-wp')
    payload = panel['helper'].calls[-1]['payload']
    assert payload['tag'] == 'pre-wp'
    assert 'password' not in json.dumps(payload).lower()


def test_backup_failure_maps_to_422(panel):
    installed(panel['repo'])
    panel['helper'].errors['backup'] = 'capacity'
    response = panel['client'].post('/domains/%s/wordpress/backup' % D1,
                                    headers=headers('root'))
    assert response.status_code == 422


# -------------------------------------------------------------------- staging


def enable_staging(panel, **overrides):
    installed(panel['repo'])
    panel['repo'].capacity = {'limits': {'max_sites': 4, 'max_subdomains': 4},
                              'status': 'active', 'sites_used': 1,
                              'subdomains_used': 0, 'owner_role': 'customer',
                              'owner_enabled': True, 'reseller_enabled': True}
    panel['repo'].capacity.update(overrides)
    panel['helper'].responses['clone-staging'] = {
        'status': 'ok', 'version': '6.8.2',
        'admin_url': 'https://staging.example.test/wp-admin/',
        'basic_auth': {'username': 'staging', 'password': 'one-time-secret'}}


def test_customer_cannot_clone_staging(panel):
    installed(panel['repo'])
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('c1'), json={'subdomain': 'staging'})
    assert response.status_code == 403


def test_staging_rejects_reserved_subdomain(panel):
    enable_staging(panel)
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('root'), json={'subdomain': 'mail'})
    assert response.status_code == 422


def test_staging_rejects_existing_hostname(panel):
    enable_staging(panel)
    panel['repo'].taken = True
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('root'), json={'subdomain': 'staging'})
    assert response.status_code == 409


def test_staging_plan_site_limit(panel):
    enable_staging(panel, sites_used=4)
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('root'), json={'subdomain': 'staging'})
    assert response.status_code == 422


def test_staging_plan_subdomain_limit(panel):
    enable_staging(panel, subdomains_used=4)
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('root'), json={'subdomain': 'staging'})
    assert response.status_code == 422


def test_staging_limit_refused_at_registration_is_named(panel):
    enable_staging(panel)

    def refuse(**kwargs):
        raise HTTPException(409, 'Reseller quota exceeded')
    panel['repo'].create_staging = refuse
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('root'), json={'subdomain': 'staging'})
    assert response.status_code == 409 and response.json()['detail'] == 'Reseller quota exceeded'
    assert panel['provisioned'] == [] and panel['db'].calls == []


def test_staging_host_capacity(panel, monkeypatch):
    import wordpress_api
    monkeypatch.setattr(wordpress_api, 'admission_limits', lambda: (512, 1000))
    enable_staging(panel)
    panel['repo'].host = {'ram_mb': 512, 'cpu_millis': 750}
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('root'), json={'subdomain': 'staging'})
    assert response.status_code == 422


def test_staging_uses_the_host_admission_envelope(panel, monkeypatch):
    # Regression (smoke test 2026-12-15): a host reserving more than the old
    # fixed 512 MiB refused every staging copy although admission had room.
    import wordpress_api
    monkeypatch.setattr(wordpress_api, 'admission_limits', lambda: (7864, 16000))
    enable_staging(panel)
    panel['repo'].host = {'ram_mb': 1792, 'cpu_millis': 3500}
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('root'), json={'subdomain': 'staging'})
    assert response.status_code == 201, response.text


def test_staging_requires_customer_owner(panel):
    enable_staging(panel, owner_role='superadmin')
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('root'), json={'subdomain': 'staging'})
    assert response.status_code == 422


def test_staging_success_registers_runtime_and_returns_credentials_once(panel):
    enable_staging(panel)
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('root'), json={'subdomain': 'Stage'})
    assert response.status_code == 201
    body = response.json()
    assert body['target']['hostname'] == 'stage.example.test'
    assert body['basic_auth']['password'] == 'one-time-secret'
    assert body['password_notice']
    assert panel['provisioned'] == [panel['repo'].created[0]['site_id']]
    assert panel['db'].calls[-1]['action'] == 'create'
    assert panel['repo'].statuses[-1]['status'] == 'active'
    assert panel['repo'].usage == [SUB]
    clone_payload = [call for call in panel['helper'].calls
                     if call['action'] == 'clone-staging'][0]['payload']
    assert clone_payload['target_domain'] == 'stage.example.test'
    assert clone_payload['db_password'] == panel['db'].calls[-1]['password']
    assert clone_payload['db_name'] == panel['db'].calls[-1]['name']
    stored = json.dumps({'ops': panel['repo'].ops, 'audits': panel['audits']})
    assert 'one-time-secret' not in stored


def test_staging_belongs_to_the_primary_domain_and_gets_a_dns_record(panel, monkeypatch):
    enable_staging(panel)
    monkeypatch.setitem(ROWS[D1], 'primary_domain_id', 'primary-id')
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('root'), json={'subdomain': 'stage'})
    assert response.status_code == 201 and response.json()['dns_record'] == 'created'
    assert panel['repo'].created[0]['parent_domain_id'] == 'primary-id'
    assert panel['hosts'] == [('primary-id', 'stage.example.test')]


def test_staging_provision_failure_cleans_database(panel):
    enable_staging(panel)

    def broken(site_id):
        raise RuntimeError('no runtime')

    panel['client'].app  # keep reference
    # Replace the provisioner through a fresh app sharing the same fakes.
    repo, helper, db = panel['repo'], panel['helper'], panel['db']
    app = FastAPI()
    install_wordpress(app, None, authenticate,
                      load_domain=lambda domain_id, user: ROWS.get(str(domain_id)),
                      helper=helper, database_helper=db, provisioner=broken,
                      repository=repo, clock=lambda: NOW)
    client = TestClient(app)
    response = client.post('/domains/%s/wordpress/clone-staging' % D1,
                           headers=headers('root'), json={'subdomain': 'staging'})
    assert response.status_code == 502
    assert [call['action'] for call in db.calls[-2:]] == ['create', 'delete']
    assert repo.statuses[-1]['status'] == 'failed'


def test_staging_helper_failure_cleans_database(panel):
    enable_staging(panel)
    panel['helper'].errors['clone-staging'] = 'failed'
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('root'), json={'subdomain': 'staging'})
    assert response.status_code == 502
    assert panel['db'].calls[-1]['action'] == 'delete'
    assert panel['repo'].statuses[-1]['status'] == 'failed'
    assert panel['repo'].ops[-1]['status'] == 'failed'


class QueryDB:
    def __init__(self):
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=()):
        self.calls.append({'sql': ' '.join(sql.split()), 'params': params})
        return self

    def fetchone(self):
        return None


def test_staging_status_maps_to_a_legal_site_state():
    from wordpress_api import Repository

    db = QueryDB()
    repo = Repository(lambda: db)
    repo.set_staging_status(S2, D1, 'active')
    assert db.calls[0]['params'] == ('ready', None, S2)
    assert "UPDATE domains SET status=%s" in db.calls[1]['sql']
    assert db.calls[1]['params'] == ('active', D1)
    repo.set_staging_status(S2, D1, 'failed', 'clone')
    assert db.calls[2]['params'] == ('failed', 'clone', S2)
    assert db.calls[3]['params'] == ('failed', D1)


def test_scan_summary_is_compact_and_findings_survive(panel):
    installed(panel['repo'])
    panel['helper'].responses['scan'] = {
        'status': 'ok',
        'summary': {'score': 70, 'version': '6.8.2', 'counts': {'high': 1},
                    'plugins': [{'slug': 'x', 'name': 'x' * 500}],
                    'findings': [{'id': 'core_eol', 'severity': 'high'}]},
        'findings': [{'id': 'core_eol', 'severity': 'high'}]}
    panel['client'].post('/domains/%s/wordpress/scan' % D1, headers=headers('root'))
    stored_summary = panel['repo'].scans[-1]['summary']
    assert 'plugins' not in stored_summary and 'findings' not in stored_summary
    assert panel['repo'].saved[-1]['last_scan']['finding_count'] == 1
    body = panel['client'].get('/domains/%s/wordpress' % D1,
                               headers=headers('root')).json()
    assert body['security']['findings'][0]['id'] == 'core_eol'
    assert body['last_scan']['score'] == 70


def test_backup_requires_an_installed_wordpress(panel):
    response = panel['client'].post('/domains/%s/wordpress/backup' % D1,
                                    headers=headers('root'))
    assert response.status_code == 409
    assert 'backup' not in panel['helper'].actions()


def test_staging_requires_an_installed_source(panel):
    response = panel['client'].post('/domains/%s/wordpress/clone-staging' % D1,
                                    headers=headers('root'), json={'subdomain': 'staging'})
    assert response.status_code == 409
    assert panel['repo'].created == []


def test_the_php_version_shown_is_the_sites_own(panel, monkeypatch):
    monkeypatch.setitem(ROWS, D1, domain_row(php_version='8.4'))
    body = panel['client'].get('/domains/%s/wordpress' % D1, headers=headers('root')).json()
    assert body['php_version'] == '8.4'                     # not the PHP that runs WP-CLI
