"""Public DNS API: opt-in toggle, validation, RBAC, conflicts and UI wiring.

A fake helper mirrors the real helper's only database effect (reserve/remove
the ``site_dns`` row) so the route contract is exercised without Cloudflare.
"""
import secrets

import pytest
from fastapi.testclient import TestClient

from app import create_app
from database import connect
from identity import digest

S1 = 'aaaaaaaa-1111-4111-8111-111111111111'
S2 = 'bbbbbbbb-2222-4222-8222-222222222222'
S3 = 'cccccccc-3333-4333-8333-333333333333'


class FakeHelper:
    def __init__(self, dsn):
        self.dsn = dsn
        self.calls = []
        self.override = None

    def __call__(self, action, payload):
        self.calls.append((action, dict(payload)))
        if self.override is not None:
            outcome = self.override
            self.override = None
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        if action == 'create':
            with connect(self.dsn) as db:
                db.execute(
                    "INSERT INTO site_dns(site_id,hostname,record_id,target,status)"
                    " VALUES(%s,%s,'rec-12345678','tid.cfargotunnel.com','enabled')"
                    " ON CONFLICT (site_id) DO UPDATE SET hostname=EXCLUDED.hostname,"
                    " record_id=EXCLUDED.record_id,target=EXCLUDED.target,status='enabled',"
                    " last_error=NULL,updated_at=now()",
                    (payload['site_id'], payload['hostname']))
            return {'status': 'enabled', 'hostname': payload['hostname'],
                    'record_id': 'rec-12345678', 'target': 'tid.cfargotunnel.com',
                    'changed': True}
        if action == 'delete':
            with connect(self.dsn) as db:
                db.execute('DELETE FROM site_dns WHERE site_id=%s', (payload['site_id'],))
            return {'status': 'disabled', 'removed': 1}
        if action == 'status':
            return {'status': 'enabled', 'hostname': payload.get('hostname')}
        return {'status': 'ok', 'checked': 0, 'recreated': 0, 'cleaned': 0,
                'failed': 0}


@pytest.fixture
def dns(pg_dsn, tmp_path):
    tokens = {name: secrets.token_urlsafe(32)
              for name in ('root', 'r1', 'r2', 'c1', 'c2')}
    helper = FakeHelper(pg_dsn)
    token_file = tmp_path / 'token'
    token_file.write_text('t' * 48)
    app = create_app(token_file, tmp_path / 'state',
                     runner=lambda *a, **k: {'ok': True}, dsn=pg_dsn,
                     legacy_enabled=False, site_dns_helper=helper)
    with TestClient(app) as client:
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                       "('u-root','root','x','superadmin'),"
                       "('u-r1','r1','x','reseller'),('u-r2','r2','x','reseller')")
            db.execute("INSERT INTO users(id,username,password_hash,role,reseller_id) VALUES"
                       "('u-c1','c1','x','customer','u-r1'),"
                       "('u-c2','c2','x','customer','u-r2')")
            db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,kind,profile,state) VALUES"
                       "(%s,'dns-test.acmehost.example','php-fpm','u-c1',128,250,'php','micro','ready'),"
                       "(%s,'two.acmehost.example','php-fpm','u-c2',128,250,'php','micro','ready'),"
                       "(%s,'plain.demo.test','php-fpm','u-c1',128,250,'php','micro','failed')",
                       (S1, S2, S3))
            # c1 owns the zone acmehost.example; c2 does not.
            sub = db.execute("INSERT INTO subscriptions(owner_user_id,reseller_id,plan_key,limits)"
                             " VALUES('u-c1','u-r1',(SELECT key FROM service_plans ORDER BY key LIMIT 1),"
                             "'{}') RETURNING id").fetchone()['id']
            db.execute("INSERT INTO domains(subscription_id,hostname,kind) VALUES(%s,'acmehost.example','primary')",
                       (sub,))
            for name, user in (('root', 'u-root'), ('r1', 'u-r1'), ('r2', 'u-r2'),
                               ('c1', 'u-c1'), ('c2', 'u-c2')):
                db.execute('INSERT INTO sessions(token_hash,user_id,expires_at)'
                           " VALUES(%s,%s,now()+interval '1 hour')",
                           (digest(tokens[name]), user))
        headers = {name: {'Authorization': 'Bearer ' + value}
                   for name, value in tokens.items()}
        yield client, helper, headers, pg_dsn


def enable(client, headers, site=S1, **body):
    payload = {'enabled': True, 'confirm': 'dns-test.acmehost.example'}
    payload.update(body)
    return client.post('/sites/%s/public-dns' % site, headers=headers, json=payload)


def test_get_defaults_to_off_with_suggestion(dns):
    client, _, headers, _ = dns
    response = client.get('/sites/%s/public-dns' % S1, headers=headers['c1'])
    assert response.status_code == 200
    data = response.json()
    assert data['enabled'] is False and data['status'] == 'disabled'
    assert data['suggested_hostname'] == 'dns-test.acmehost.example'
    assert data['url'] is None


def test_enable_success_persists_and_returns_url(dns):
    client, helper, headers, dsn = dns
    response = enable(client, headers['c1'])
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['enabled'] is True and data['url'] == 'https://dns-test.acmehost.example'
    assert helper.calls[-1][0] == 'create'
    with connect(dsn) as db:
        row = db.execute('SELECT * FROM site_dns WHERE site_id=%s', (S1,)).fetchone()
    assert row['status'] == 'enabled' and row['hostname'] == 'dns-test.acmehost.example'


def test_enable_requires_typed_confirmation(dns):
    client, helper, headers, _ = dns
    assert enable(client, headers['c1'], confirm='wrong.acmehost.example').status_code == 422
    assert helper.calls == []


def test_enable_rejects_protected_and_apex_names(dns):
    client, helper, headers, _ = dns
    assert enable(client, headers['c1'], hostname='mail.acmehost.example',
                  confirm='mail.acmehost.example').status_code == 422
    assert enable(client, headers['c1'], hostname='acmehost.example',
                  confirm='acmehost.example').status_code == 422
    assert enable(client, headers['c1'], hostname='cptest.acmehost.example',
                  confirm='cptest.acmehost.example').status_code == 422
    assert helper.calls == []


def test_enable_rejects_multi_level_and_foreign_zone(dns):
    client, helper, headers, _ = dns
    assert enable(client, headers['c1'], hostname='a.b.acmehost.example',
                  confirm='a.b.acmehost.example').status_code == 422
    assert enable(client, headers['c1'], hostname='a.example.org',
                  confirm='a.example.org').status_code == 422
    assert helper.calls == []


def test_enable_rejects_unknown_or_non_ready_site(dns):
    client, helper, headers, _ = dns
    assert enable(client, headers['c1'], site='dddddddd-4444-4444-8444-444444444444').status_code == 404
    # The state gate runs before name validation, so both are 409.
    assert enable(client, headers['c1'], site=S3, hostname='plain.demo.test',
                  confirm='plain.demo.test').status_code == 409
    assert enable(client, headers['c1'], site=S3).status_code == 409
    assert helper.calls == []


def test_enable_conflicts_when_hostname_already_assigned(dns):
    client, helper, headers, dsn = dns
    with connect(dsn) as db:
        db.execute("INSERT INTO site_dns(site_id,hostname,status) VALUES"
                   "(%s,'dns-test.acmehost.example','enabled')", (S2,))
    assert enable(client, headers['c1']).status_code == 409
    assert helper.calls == []


def test_enable_maps_helper_conflict_to_409(dns):
    client, helper, headers, _ = dns
    helper.override = {'status': 'failed', 'code': 'conflict',
                       'message': 'An existing DNS record is not managed by this panel'}
    assert enable(client, headers['c1']).status_code == 409


def test_enable_maps_helper_vhost_conflict_to_409(dns):
    client, helper, headers, _ = dns
    helper.override = {'status': 'failed', 'code': 'vhost',
                       'message': 'No nginx vhost serves this hostname yet'}
    assert enable(client, headers['c1']).status_code == 409


def test_enable_maps_cloudflare_failure_to_502(dns):
    client, helper, headers, _ = dns
    helper.override = {'status': 'failed', 'code': 'cloudflare',
                       'message': 'HTTP 403'}
    assert enable(client, headers['c1']).status_code == 502


def test_enable_maps_helper_exception_to_503(dns):
    client, _, headers, _ = dns
    dns[1].override = RuntimeError('boom')
    assert enable(client, headers['c1']).status_code == 503


def test_disable_removes_row_and_is_idempotent(dns):
    client, helper, headers, dsn = dns
    assert enable(client, headers['c1']).status_code == 200
    response = client.post('/sites/%s/public-dns' % S1, headers=headers['c1'],
                           json={'enabled': False, 'confirm': 'dns-test.acmehost.example'})
    assert response.status_code == 200
    assert response.json()['enabled'] is False
    with connect(dsn) as db:
        assert not db.execute('SELECT 1 FROM site_dns WHERE site_id=%s', (S1,)).fetchone()
    again = client.post('/sites/%s/public-dns' % S1, headers=headers['c1'],
                        json={'enabled': False, 'confirm': 'anything'})
    assert again.status_code == 200 and again.json()['enabled'] is False


def test_disable_requires_matching_confirmation(dns):
    client, _, headers, _ = dns
    assert enable(client, headers['c1']).status_code == 200
    response = client.post('/sites/%s/public-dns' % S1, headers=headers['c1'],
                           json={'enabled': False, 'confirm': 'wrong'})
    assert response.status_code == 422


def test_rbac_owner_reseller_and_superadmin(dns):
    client, _, headers, _ = dns
    assert client.get('/sites/%s/public-dns' % S1, headers=headers['c1']).status_code == 200
    assert client.get('/sites/%s/public-dns' % S1, headers=headers['c2']).status_code == 404
    assert client.get('/sites/%s/public-dns' % S1, headers=headers['r1']).status_code == 200
    assert client.get('/sites/%s/public-dns' % S1, headers=headers['r2']).status_code == 404
    assert client.get('/sites/%s/public-dns' % S1, headers=headers['root']).status_code == 200
    assert enable(client, headers['c2']).status_code == 404


def test_status_endpoint_calls_helper_for_live_state(dns):
    client, helper, headers, _ = dns
    assert enable(client, headers['c1']).status_code == 200
    response = client.post('/sites/%s/public-dns/status' % S1, headers=headers['c1'])
    assert response.status_code == 200
    assert helper.calls[-1][0] == 'status'


def test_admin_reconcile_is_superadmin_only(dns):
    client, helper, headers, _ = dns
    assert client.post('/admin/public-dns/reconcile', headers=headers['r1']).status_code == 403
    response = client.post('/admin/public-dns/reconcile', headers=headers['root'])
    assert response.status_code == 200 and helper.calls[-1][0] == 'reconcile'


def test_sites_list_exposes_public_dns_fields(dns):
    client, _, headers, _ = dns
    assert enable(client, headers['c1']).status_code == 200
    body = client.get('/sites', headers=headers['c1']).json()
    site = next(s for s in body['sites'] if s['id'] == S1)
    assert site['public_dns_status'] == 'enabled'
    assert site['public_dns_hostname'] == 'dns-test.acmehost.example'


def test_unknown_fields_are_rejected(dns):
    client, _, headers, _ = dns
    response = client.post('/sites/%s/public-dns' % S1, headers=headers['c1'],
                           json={'enabled': True, 'confirm': 'x', 'token': 'x'})
    assert response.status_code == 422


def test_responses_never_include_secrets(dns):
    client, _, headers, _ = dns
    text = client.get('/sites/%s/public-dns' % S1, headers=headers['c1']).text.lower()
    assert 'bearer' not in text and 'cloudflare_api' not in text
    assert 'authorization' not in text


def test_ui_has_opt_in_toggle_and_typed_confirmation():
    from pathlib import Path
    js = (Path(__file__).parents[1] / 'static' / 'app.js').read_text()
    assert 'publicDnsCard' in js and '/public-dns' in js
    assert 'Genel DNS' in js and "public-dns-on-" in js and "public-dns-off-" in js


def test_migration_20_defines_site_dns():
    from pathlib import Path
    sql = (Path(__file__).parents[1] / 'migrations' / '020_site_dns.sql').read_text()
    assert 'CREATE TABLE site_dns' in sql
    assert 'UNIQUE' in sql and 'hostname' in sql
    assert 'INSERT INTO schema_migrations(version) VALUES(20)' in sql


def test_customer_cannot_publish_under_someone_elses_domain(dns):
    client, helper, headers, _ = dns
    response = client.post('/sites/%s/public-dns' % S2, headers=headers['c2'],
                           json={'enabled': True, 'hostname': 'login.acmehost.example',
                                 'confirm': 'login.acmehost.example'})
    assert response.status_code == 403
    assert not [call for call in helper.calls if call[0] == 'create']
    # the zone owner and the superadmin may
    assert enable(client, headers['c1']).status_code == 200
    root = client.post('/sites/%s/public-dns' % S2, headers=headers['root'],
                       json={'enabled': True, 'hostname': 'two.acmehost.example',
                             'confirm': 'two.acmehost.example'})
    assert root.status_code == 200

