"""Per-domain DNS API: validation matrix, RBAC, conflicts, failures, audit.

The PowerDNS server is replaced by an in-memory fake that speaks the same JSON
contract as the root helper (``list``, ``read``, ``apply``) and enforces the same
zone-relative rule. The fixture mounts the router on a minimal FastAPI app with
a stub bearer authenticator, so the real database, visibility rules and audit
trail are exercised without app.py wiring.
"""
import copy
import json
import os
import secrets
from uuid import uuid4

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import make_conninfo

import dns_api
from database import connect, migrate

TOKENS = {'root': 'u-root', 'r1': 'u-r1', 'r2': 'u-r2', 'c1': 'u-c1', 'c2': 'u-c2'}
D1, D2, D3, D4, D5, D6, D7 = ('d0000000-0000-4000-8000-00000000000%d' % index
                              for index in range(1, 8))
SUB1, SUB2 = ('50000000-0000-4000-8000-00000000000%d' % index for index in (1, 2))


def rr(name, rtype, ttl, *contents):
    return {'name': name + '.', 'type': rtype, 'ttl': ttl,
            'records': [{'content': content, 'disabled': False} for content in contents]}


def zone_doc(name, rrsets, serial=1):
    return {'name': name + '.', 'kind': 'Native', 'account': 'dns-test',
            'serial': serial, 'rrsets': rrsets}


class FakeDns:
    """In-memory PowerDNS helper; snapshot digests guard concurrent writes."""

    def __init__(self, zones):
        self.zones = {name: dns_api.parse_zone(doc) for name, doc in zones.items()}
        self.calls = []
        self.fail = {}
        self.before_apply = None

    def doc(self, snapshot):
        return zone_doc(snapshot['name'], [
            {'name': name + '.', 'type': rtype, 'ttl': value['ttl'],
             'records': [dict(record) for record in value['records']]}
            for (name, rtype), value in snapshot['rrsets'].items()],
            serial=snapshot['serial'])

    def __call__(self, action, payload):
        self.calls.append((action, copy.deepcopy(payload)))
        if action in self.fail:
            outcome = self.fail[action]
            if isinstance(outcome, Exception):
                raise outcome
            return copy.deepcopy(outcome)
        if action == 'list':
            return {'status': 'ok', 'zones': [
                {'name': item['name'], 'kind': item['kind'], 'serial': item['serial']}
                for item in self.zones.values()]}
        if action == 'read':
            snapshot = self.zones.get(payload.get('zone'))
            if snapshot is None:
                return {'status': 'failed', 'code': 'zone_not_found',
                        'message': 'missing'}
            return {'status': 'ok', 'zone': self.doc(snapshot)}
        if action == 'apply':
            snapshot = self.zones.get(payload.get('zone'))
            if snapshot is None:
                return {'status': 'failed', 'code': 'zone_not_found',
                        'message': 'missing'}
            if self.before_apply:
                hook, self.before_apply = self.before_apply, None
                hook(snapshot)
            if payload.get('digest') != dns_api.snapshot_digest(snapshot):
                return {'status': 'failed', 'code': 'stale',
                        'message': dns_api.STALE_MESSAGE}
            for change in payload.get('changes') or []:
                key = (change['name'].rstrip('.'), change['type'])
                if change.get('op') == 'delete':
                    snapshot['rrsets'].pop(key, None)
                else:
                    snapshot['rrsets'][key] = {
                        'ttl': change['ttl'],
                        'records': [{'content': record['content'],
                                     'disabled': bool(record.get('disabled'))}
                                    for record in change['records']]}
            snapshot['serial'] += 1
            return {'status': 'ok', 'applied': len(payload.get('changes') or [])}
        if action == 'create':
            zone = payload.get('zone')
            if zone in self.zones:
                return {'status': 'ok', 'created': False}
            self.zones[zone] = dns_api.parse_zone(zone_doc(zone, [
                rr(zone, 'NS', 60, 'ns1.panel.test.'),
                rr(zone, 'SOA', 60, 'ns1.panel.test. hostmaster.%s. 1 3600 600 86400 60' % zone),
            ]))
            return {'status': 'ok', 'created': True}
        return {'status': 'failed', 'code': 'invalid', 'message': 'unknown action'}


def seed_zones():
    ns = 'ns.demo.test.'
    return {
        'demo.test': zone_doc('demo.test', [
            rr('demo.test', 'A', 60, '10.0.0.5'),
            rr('demo.test', 'NS', 60, ns),
            rr('ns.demo.test', 'A', 60, '127.0.0.1'),
            rr('demo.test', 'SOA', 60,
               'ns.demo.test. hostmaster.demo.test. 1 3600 600 86400 60'),
            rr('www.demo.test', 'CNAME', 60, 'demo.test.'),
        ]),
        'tpl.test': zone_doc('tpl.test', [
            rr('tpl.test', 'A', 60, '10.0.0.9'),
            rr('tpl.test', 'NS', 60, 'ns.tpl.test.'),
            rr('tpl.test', 'SOA', 60,
               'ns.tpl.test. hostmaster.tpl.test. 1 3600 600 86400 60'),
        ]),
        'warn.test': zone_doc('warn.test', [
            rr('warn.test', 'CNAME', 60, 'elsewhere.test.'),
            rr('warn.test', 'A', 60, '10.0.0.7', '10.0.0.7'),
            rr('warn.test', 'NS', 60, 'ns.warn.test.'),
            rr('warn.test', 'SOA', 60,
               'ns.warn.test. hostmaster.warn.test. 1 3600 600 86400 60'),
        ]),
        'shared.test': zone_doc('shared.test', [
            rr('shared.test', 'A', 60, '10.0.0.8'),
            rr('shared.test', 'NS', 60, 'ns.shared.test.'),
            rr('shared.test', 'SOA', 60,
               'ns.shared.test. hostmaster.shared.test. 1 3600 600 86400 60'),
        ]),
        'empty.test': zone_doc('empty.test', [
            rr('empty.test', 'NS', 60, 'ns.empty.test.'),
            rr('empty.test', 'SOA', 60,
               'ns.empty.test. hostmaster.empty.test. 1 3600 600 86400 60'),
        ]),
    }


def seed_database(dsn):
    domains = [
        (D1, 'demo.test', SUB1, 'primary'), (D4, 'blog.demo.test', SUB1, 'addon'),
        (D5, 'tpl.test', SUB1, 'addon'), (D6, 'warn.test', SUB1, 'addon'),
        (D7, 'empty.test', SUB1, 'addon'),
        (D2, 'nozone.example.com', SUB2, 'primary'),
        (D3, 'shared.test', SUB2, 'addon'),
    ]
    with connect(dsn) as db:
        db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                   "('u-root','root','x','superadmin'),"
                   "('u-r1','r1','x','reseller'),('u-r2','r2','x','reseller')")
        db.execute("INSERT INTO users(id,username,password_hash,role,reseller_id) VALUES"
                   "('u-c1','c1','x','customer','u-r1'),"
                   "('u-c2','c2','x','customer','u-r2')")
        db.execute(
            "INSERT INTO subscriptions(id,owner_user_id,reseller_id,plan_key,limits)"
            ' VALUES(%s,%s,%s,%s,%s), (%s,%s,%s,%s,%s)',
            (SUB1, 'u-c1', 'u-r1', 'micro', '{}', SUB2, 'u-c2', 'u-r2', 'micro', '{}'))
        for domain_id, hostname, subscription, kind in domains:
            db.execute(
                'INSERT INTO domains(id,subscription_id,hostname,kind)'
                ' VALUES(%s,%s,%s,%s)',
                (domain_id, subscription, hostname, kind))


@pytest.fixture
def pg_dsn():
    # The shared conftest drops `public` from search_path, so the database-wide
    # citext extension (created by migration 021) would be invisible.
    base = os.getenv('CONTROL_TEST_DATABASE_URL')
    if not base:
        pytest.skip('Set CONTROL_TEST_DATABASE_URL to an isolated test database owner DSN')
    with connect(base) as db:
        name = db.execute('SELECT current_database() AS name').fetchone()['name']
        if not name.endswith('_test'):
            pytest.fail('Test database name must end in _test')
        schema = 'test_dns_' + uuid4().hex
        db.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(schema)))
        # Install citext inside the throwaway schema: the shared conftest keeps
        # `public` out of search_path, and dropping the schema removes it again.
        if not db.execute("SELECT 1 FROM pg_extension WHERE extname='citext'").fetchone():
            db.execute(sql.SQL('CREATE EXTENSION citext SCHEMA {}')
                       .format(sql.Identifier(schema)))
    dsn = make_conninfo(base, options='-c search_path=' + schema + ',public')
    with connect(dsn) as db:
        migrate(db)
    yield dsn
    with connect(base) as db:
        db.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(schema)))


def auth(dsn):
    def authenticate(request: Request):
        header = request.headers.get('authorization', '')
        token = header[7:] if header.lower().startswith('bearer ') else ''
        user_id = TOKENS.get(token)
        if not user_id:
            raise HTTPException(401, 'unauthenticated')
        with connect(dsn) as db:
            row = db.execute('SELECT * FROM users WHERE id=%s', (user_id,)).fetchone()
        if not row:
            raise HTTPException(401, 'unauthenticated')
        return row
    return authenticate


@pytest.fixture
def dns(pg_dsn):
    fake = FakeDns(seed_zones())
    seed_database(pg_dsn)
    app = FastAPI()
    dns_api.install_dns(app, lambda: connect(pg_dsn), auth(pg_dsn), helper=fake)
    with TestClient(app) as client:
        headers = {name: {'Authorization': 'Bearer ' + name} for name in TOKENS}
        yield client, fake, headers, pg_dsn


def get(client, headers, domain=D1):
    return client.get('/domains/%s/dns' % domain, headers=headers)


def create(client, headers, domain=D1, **body):
    payload = {'name': 'api', 'type': 'A', 'ttl': 300, 'content': '10.0.0.10'}
    payload.update(body)
    return client.post('/domains/%s/dns/records' % domain, headers=headers, json=payload)


def find_record(client, headers, domain, rtype):
    data = get(client, headers, domain).json()
    return next(record for record in data['records'] if record['type'] == rtype)


def audit_events(dsn, domain=D1):
    with connect(dsn) as db:
        rows = db.execute('SELECT event,detail FROM subscription_events'
                          ' WHERE domain_id=%s ORDER BY id', (domain,)).fetchall()
    return [(row['event'], row['detail']) for row in rows]


def test_get_returns_zone_records_and_capabilities(dns):
    client, _, headers, _ = dns
    response = get(client, headers['root'])
    assert response.status_code == 200
    data = response.json()
    assert data['domain']['hostname'] == 'demo.test'
    assert data['zone'] == {'name': 'demo.test', 'exists': True, 'kind': 'Native',
                            'serial': 1, 'account': 'dns-test'}
    names = {(record['name'], record['type']) for record in data['records']}
    assert ('demo.test', 'A') in names and ('www.demo.test', 'CNAME') in names
    assert data['capabilities']['can_edit'] is True
    assert data['capabilities']['ttl']['min'] == 60


def test_get_never_returns_secrets(dns):
    client, _, headers, _ = dns
    body = get(client, headers['root']).text
    assert 'api-key' not in body.lower() and 'api_key' not in body.lower()
    assert 'password' not in body.lower()


def test_get_rejects_invalid_and_unknown_ids(dns):
    client, _, headers, _ = dns
    assert client.get('/domains/not-a-uuid/dns', headers=headers['root']).status_code == 404
    assert get(client, headers['root'], str(uuid4())).status_code == 404


def test_customer_is_read_only(dns):
    client, _, headers, _ = dns
    data = get(client, headers['c1']).json()
    assert data['capabilities']['read_only'] is True
    assert data['capabilities']['can_edit'] is False
    assert data['records']


def test_reseller_sees_own_customer_domain(dns):
    client, _, headers, _ = dns
    assert get(client, headers['r1']).status_code == 200


def test_other_reseller_gets_404(dns):
    client, _, headers, _ = dns
    assert get(client, headers['r2']).status_code == 404


def test_other_customer_gets_404(dns):
    client, _, headers, _ = dns
    assert get(client, headers['c2']).status_code == 404


def test_zone_missing_is_reported_not_fatal(dns):
    client, _, headers, _ = dns
    response = get(client, headers['root'], D2)
    assert response.status_code == 200
    data = response.json()
    assert data['zone']['exists'] is False and data['records'] == []
    assert data['warnings'][0]['code'] == 'zone_missing'


def test_get_reports_conflict_warnings(dns):
    client, _, headers, _ = dns
    codes = {item['code'] for item in get(client, headers['root'], D6).json()['warnings']}
    assert {'apex_cname', 'cname_conflict', 'duplicate_record', 'managed_ns'} <= codes


def test_managed_records_are_not_editable_for_customers(dns):
    client, _, headers, _ = dns
    data = get(client, headers['c1']).json()
    soa = next(record for record in data['records'] if record['type'] == 'SOA')
    ns = next(record for record in data['records'] if record['type'] == 'NS')
    assert soa['managed'] and not soa['editable']
    assert ns['managed'] and not ns['editable']
    root = get(client, headers['root']).json()
    assert next(record for record in root['records']
                if record['type'] == 'NS')['editable'] is True


def test_helper_unavailable_is_503(dns):
    client, fake, headers, _ = dns
    fake.fail['list'] = {'status': 'failed', 'code': 'pdns_error', 'message': 'x'}
    assert get(client, headers['root']).status_code == 503


def test_helper_exception_is_503(dns):
    client, fake, headers, _ = dns
    fake.fail['list'] = RuntimeError('helper missing')
    assert get(client, headers['root']).status_code == 503


def test_helper_invalid_payload_is_503(dns):
    client, fake, headers, _ = dns
    fake.fail['list'] = ['not', 'an', 'object']
    assert get(client, headers['root']).status_code == 503


def test_create_record_updates_zone_and_audit(dns):
    client, fake, headers, dsn = dns
    response = create(client, headers['root'])
    assert response.status_code == 201
    data = response.json()
    assert data['record']['name'] == 'api.demo.test'
    assert data['record']['content'] == '10.0.0.10'
    assert any(record['name'] == 'api.demo.test'
               for record in data['records'])
    assert fake.zones['demo.test']['rrsets'][('api.demo.test', 'A')]['ttl'] == 300
    assert audit_events(dsn)[-1][0] == 'dns.record.create'


def test_create_relative_and_apex_names(dns):
    client, _, headers, _ = dns
    assert create(client, headers['root'], name='mail').json()['record']['name'] \
        == 'mail.demo.test'
    assert create(client, headers['root'], name='@').json()['record']['name'] \
        == 'demo.test'
    assert create(client, headers['root'], name='mail2.demo.test').json()['record'] \
        ['name'] == 'mail2.demo.test'


def test_create_cname_at_apex_is_422(dns):
    client, _, headers, _ = dns
    response = create(client, headers['root'], name='@', type='CNAME',
                      content='other.test')
    assert response.status_code == 422


def test_create_cname_conflict_is_409(dns):
    client, _, headers, _ = dns
    response = create(client, headers['root'], name='www', type='CNAME',
                      content='other.test')
    assert response.status_code == 409


def test_create_a_where_cname_exists_is_409(dns):
    client, _, headers, _ = dns
    response = create(client, headers['root'], name='www')
    assert response.status_code == 409


def test_create_duplicate_is_409(dns):
    client, _, headers, _ = dns
    body = {'name': 'demo.test', 'type': 'A', 'ttl': 60, 'content': '10.0.0.5'}
    assert create(client, headers['root'], **body).status_code == 409


@pytest.mark.parametrize('record_type,content,extra,status', [
    ('A', '10.0.0.300', {}, 422),
    ('AAAA', '2001:db8:::1', {}, 422),
    ('CNAME', 'bad host', {}, 422),
    ('MX', 'mail.demo.test', {}, 422),
    ('MX', 'mail.demo.test', {'priority': 10}, 201),
    ('TXT', 'line\nbreak', {}, 422),
    ('CAA', '0 issue ""', {}, 422),
    ('SRV', '5 443 host.demo.test', {}, 422),
    ('SRV', '5 443 host.demo.test', {'priority': 10,
                                     'name': '_sip._tcp'}, 201),
])
def test_create_validation_matrix(dns, record_type, content, extra, status):
    client, _, headers, _ = dns
    body = {'name': 'host', 'type': record_type, 'content': content, 'ttl': 300}
    body.update(extra)
    assert create(client, headers['root'], **body).status_code == status


def test_create_txt_is_chunked_and_quoted(dns):
    client, _, headers, _ = dns
    response = create(client, headers['root'], name='txt', type='TXT',
                      content='a' * 300)
    assert response.status_code == 201
    stored = response.json()['records']
    txt = next(record for record in stored if record['type'] == 'TXT')
    assert txt['content'].count('"') == 4


@pytest.mark.parametrize('ttl', [59, 86401, 'abc'])
def test_create_ttl_bounds(dns, ttl):
    client, _, headers, _ = dns
    assert create(client, headers['root'], ttl=ttl).status_code == 422


def test_create_outside_domain_is_422(dns):
    client, _, headers, _ = dns
    assert create(client, headers['root'], name='www.other.com').status_code == 422


def test_create_outside_enclosing_zone_is_422(dns):
    client, _, headers, _ = dns
    assert create(client, headers['root'], name='x.other.test').status_code == 422


def test_customer_cannot_create(dns):
    client, _, headers, _ = dns
    assert create(client, headers['c1']).status_code == 403


def test_reseller_can_write_own_customer_domain(dns):
    client, _, headers, _ = dns
    assert create(client, headers['r1']).status_code == 201


def test_reseller_cannot_write_other_domain(dns):
    client, _, headers, _ = dns
    assert create(client, headers['r2']).status_code == 404


def test_create_in_missing_zone_is_409(dns):
    client, _, headers, _ = dns
    assert create(client, headers['root'], domain=D2).status_code == 409


def test_subdomain_writes_into_enclosing_zone(dns):
    client, fake, headers, _ = dns
    response = create(client, headers['root'], domain=D4, name='api')
    assert response.status_code == 201
    assert response.json()['record']['name'] == 'api.blog.demo.test'
    assert response.json()['zone']['name'] == 'demo.test'


def test_patch_record_content_and_ttl(dns):
    client, fake, headers, dsn = dns
    record = find_record(client, headers['root'], D1, 'A')
    response = client.patch('/domains/%s/dns/records/%s' % (D1, record['id']),
                            headers=headers['root'],
                            json={'content': '10.0.0.20', 'ttl': 900})
    assert response.status_code == 200
    assert response.json()['record']['content'] == '10.0.0.20'
    assert response.json()['record']['ttl'] == 900
    assert audit_events(dsn)[-1][0] == 'dns.record.update'


def test_patch_unknown_record_is_404(dns):
    client, _, headers, _ = dns
    assert client.patch('/domains/%s/dns/records/r%s' % (D1, '0' * 24),
                        headers=headers['root'],
                        json={'ttl': 300}).status_code == 404
    assert client.patch('/domains/%s/dns/records/nope' % D1,
                        headers=headers['root'],
                        json={'ttl': 300}).status_code == 404


def test_patch_requires_a_change(dns):
    client, _, headers, _ = dns
    record = find_record(client, headers['root'], D1, 'A')
    response = client.patch('/domains/%s/dns/records/%s' % (D1, record['id']),
                            headers=headers['root'], json={})
    assert response.status_code == 422


def test_patch_type_change_into_cname_conflict(dns):
    client, _, headers, _ = dns
    create(client, headers['root'], name='multi', content='10.0.0.41')
    create(client, headers['root'], name='multi', content='10.0.0.42')
    record = next(item for item in get(client, headers['root']).json()['records']
                  if item['name'] == 'multi.demo.test')
    response = client.patch('/domains/%s/dns/records/%s' % (D1, record['id']),
                            headers=headers['root'],
                            json={'type': 'CNAME', 'content': 'other.test'})
    assert response.status_code == 409


def test_patch_cname_rename_cannot_create_a_self_loop(dns):
    client, _, headers, _ = dns
    create(client, headers['root'], name='loop', type='CNAME',
           content='target.demo.test')
    record = next(item for item in get(client, headers['root']).json()['records']
                  if item['name'] == 'loop.demo.test')
    response = client.patch('/domains/%s/dns/records/%s' % (D1, record['id']),
                            headers=headers['root'],
                            json={'name': 'target.demo.test'})
    assert response.status_code == 422


def test_patch_duplicate_is_409(dns):
    client, _, headers, _ = dns
    create(client, headers['root'], name='dup', content='10.0.0.30')
    record = next(item for item in get(client, headers['root']).json()['records']
                  if item['name'] == 'dup.demo.test')
    response = client.patch('/domains/%s/dns/records/%s' % (D1, record['id']),
                            headers=headers['root'],
                            json={'content': '10.0.0.5', 'name': 'demo.test'})
    assert response.status_code == 409


def test_patch_ns_requires_superadmin_force(dns):
    client, _, headers, _ = dns
    record = find_record(client, headers['root'], D1, 'NS')
    url = '/domains/%s/dns/records/%s' % (D1, record['id'])
    assert client.patch(url, headers=headers['r1'],
                        json={'content': 'ns2.demo.test'}).status_code == 403
    assert client.patch(url, headers=headers['root'],
                        json={'content': 'ns2.demo.test'}).status_code == 403
    assert client.patch(url, headers=headers['root'], json={
        'content': 'ns2.demo.test', 'force': True}).status_code == 200


def test_patch_or_delete_soa_is_422(dns):
    client, _, headers, _ = dns
    record = find_record(client, headers['root'], D1, 'SOA')
    url = '/domains/%s/dns/records/%s' % (D1, record['id'])
    assert client.patch(url, headers=headers['root'],
                        json={'ttl': 300}).status_code == 422
    assert client.delete(url + '?confirm=demo.test&force=true',
                         headers=headers['root']).status_code == 422


def test_delete_requires_typed_confirmation(dns):
    client, _, headers, _ = dns
    record = find_record(client, headers['root'], D1, 'A')
    url = '/domains/%s/dns/records/%s' % (D1, record['id'])
    assert client.delete(url, headers=headers['root']).status_code == 422
    assert client.delete(url + '?confirm=wrong', headers=headers['root']).status_code == 422
    response = client.delete(url + '?confirm=DEMO.TEST.', headers=headers['root'])
    assert response.status_code == 200 and response.json()['deleted'] is True


def test_delete_never_removes_last_apex_ns(dns):
    client, _, headers, _ = dns
    record = find_record(client, headers['root'], D1, 'NS')
    response = client.delete('/domains/%s/dns/records/%s?confirm=demo.test&force=true'
                             % (D1, record['id']), headers=headers['root'])
    assert response.status_code == 409


def test_delete_ns_without_force_is_403(dns):
    client, _, headers, _ = dns
    record = find_record(client, headers['root'], D1, 'NS')
    response = client.delete('/domains/%s/dns/records/%s?confirm=demo.test'
                             % (D1, record['id']), headers=headers['root'])
    assert response.status_code == 403


def test_customer_cannot_delete(dns):
    client, _, headers, _ = dns
    record = find_record(client, headers['root'], D1, 'A')
    assert client.delete('/domains/%s/dns/records/%s?confirm=demo.test'
                         % (D1, record['id']), headers=headers['c1']).status_code == 403


def test_delete_writes_audit(dns):
    client, _, headers, dsn = dns
    create(client, headers['root'], name='gone')
    record = next(item for item in get(client, headers['root']).json()['records']
                  if item['name'] == 'gone.demo.test')
    assert client.delete('/domains/%s/dns/records/%s?confirm=gone.demo.test'
                         % (D1, record['id']), headers=headers['root']).status_code == 200
    assert audit_events(dsn)[-1][0] == 'dns.record.delete'


def test_stale_snapshot_is_409(dns):
    client, fake, headers, _ = dns

    def concurrent(snapshot):
        snapshot['rrsets'][('demo.test', 'TXT')] = {
            'ttl': 60, 'records': [{'content': '"other"', 'disabled': False}]}
    fake.before_apply = concurrent
    assert create(client, headers['root']).status_code == 409


def test_template_dry_run_does_not_write(dns):
    client, fake, headers, dsn = dns
    response = client.post('/domains/%s/dns/template' % D5,
                           headers=headers['root'], json={'dry_run': True, 'mail': True})
    assert response.status_code == 200
    data = response.json()
    assert data['dry_run'] is True and data['mail'] is True
    actions = {(item['name'], item['type']): item['action'] for item in data['changes']}
    assert actions[('tpl.test', 'A')] == 'skip'
    assert actions[('www.tpl.test', 'CNAME')] == 'create'
    assert actions[('tpl.test', 'TXT')] == 'create'           # SPF
    assert actions[('_dmarc.tpl.test', 'TXT')] == 'create'
    assert actions[('webmail.tpl.test', 'A')] == 'create'
    # No mail host / DKIM key known in this app: those rows are skipped, not half-filled.
    assert ('tpl.test', 'MX') not in actions
    assert not any(name.endswith('_domainkey.tpl.test') for name, _ in actions)
    assert ('tpl.test', 'TXT') not in fake.zones['tpl.test']['rrsets']
    assert audit_events(dsn, D5) == []


def test_template_without_mail_has_only_web_rows(dns):
    client, _, headers, _ = dns
    data = client.post('/domains/%s/dns/template' % D5, headers=headers['root'],
                       json={'dry_run': True}).json()
    assert data['mail'] is False
    assert {(item['name'], item['type']) for item in data['changes']} == {
        ('tpl.test', 'A'), ('www.tpl.test', 'CNAME')}


def test_template_customer_can_preview_but_not_apply(dns):
    client, _, headers, _ = dns
    assert client.post('/domains/%s/dns/template' % D1, headers=headers['c1'],
                       json={'dry_run': True}).status_code == 200
    applied = {'dry_run': False, 'confirm': 'demo.test'}
    assert client.post('/domains/%s/dns/template' % D1, headers=headers['c1'],
                       json=applied).status_code == 403


def test_template_reports_conflict_and_refuses_without_overwrite(dns):
    client, _, headers, _ = dns
    preview = client.post('/domains/%s/dns/template' % D1, headers=headers['root'],
                          json={'dry_run': True, 'site_ip': '10.0.0.99'}).json()
    assert preview['summary']['conflict'] == 1
    conflict = next(item for item in preview['changes'] if item['action'] == 'conflict')
    assert conflict['name'] == 'demo.test' and conflict['existing'] == '10.0.0.5'
    response = client.post('/domains/%s/dns/template' % D1, headers=headers['root'],
                           json={'dry_run': False, 'site_ip': '10.0.0.99',
                                 'confirm': 'demo.test'})
    assert response.status_code == 409


def test_template_apply_requires_confirmation(dns):
    client, _, headers, _ = dns
    body = {'dry_run': False, 'confirm': 'wrong.test'}
    assert client.post('/domains/%s/dns/template' % D5, headers=headers['root'],
                       json=body).status_code == 422


def test_template_apply_writes_records_and_audit(dns):
    client, fake, headers, dsn = dns
    response = client.post('/domains/%s/dns/template' % D5, headers=headers['root'],
                           json={'dry_run': False, 'confirm': 'tpl.test', 'mail': True})
    assert response.status_code == 200
    data = response.json()
    assert data['applied'] >= 1
    rrsets = fake.zones['tpl.test']['rrsets']
    assert rrsets[('www.tpl.test', 'CNAME')]['records'][0]['content'] == 'tpl.test.'
    assert rrsets[('webmail.tpl.test', 'A')]['records'][0]['content'] == '10.0.0.9'
    assert '"v=spf1 mx a ~all"' in [r['content'] for r in rrsets[('tpl.test', 'TXT')]['records']]
    assert ('_dmarc.tpl.test', 'TXT') in rrsets
    assert audit_events(dsn, D5)[-1][0] == 'dns.template.apply'


def test_template_requires_site_ip_when_no_apex(dns):
    client, _, headers, _ = dns
    response = client.post('/domains/%s/dns/template' % D7, headers=headers['root'],
                           json={'dry_run': True})
    assert response.status_code == 422


def test_template_rejects_invalid_site_ip(dns):
    client, _, headers, _ = dns
    response = client.post('/domains/%s/dns/template' % D5, headers=headers['root'],
                           json={'dry_run': True, 'site_ip': 'not-an-ip'})
    assert response.status_code == 422


def test_template_overwrite_replaces_conflicting_apex(dns):
    client, fake, headers, _ = dns
    response = client.post('/domains/%s/dns/template' % D1, headers=headers['root'],
                           json={'dry_run': False, 'confirm': 'demo.test',
                                 'site_ip': '10.0.0.99', 'overwrite': True})
    assert response.status_code == 200
    apex = fake.zones['demo.test']['rrsets'][('demo.test', 'A')]
    assert apex['records'][0]['content'] == '10.0.0.99' and apex['ttl'] == 3600


def test_template_txt_is_merged_not_replaced(dns):
    client, fake, headers, _ = dns
    create(client, headers['root'], domain=D5, name='@', type='TXT',
           content='google-site-verification=abc')
    response = client.post('/domains/%s/dns/template' % D5, headers=headers['root'],
                           json={'dry_run': False, 'confirm': 'tpl.test', 'mail': True})
    assert response.status_code == 200
    contents = [r['content'] for r in fake.zones['tpl.test']['rrsets'][('tpl.test', 'TXT')]['records']]
    assert '"google-site-verification=abc"' in contents
    assert '"v=spf1 mx a ~all"' in contents


def test_template_existing_spf_is_a_conflict(dns):
    client, _, headers, _ = dns
    create(client, headers['root'], domain=D5, name='@', type='TXT',
           content='v=spf1 include:_spf.google.com ~all')
    preview = client.post('/domains/%s/dns/template' % D5, headers=headers['root'],
                          json={'dry_run': True, 'mail': True}).json()
    spf = [item for item in preview['changes']
           if item['name'] == 'tpl.test' and item['type'] == 'TXT']
    assert spf and spf[0]['action'] == 'conflict'


def test_template_never_touches_ns_or_soa(dns):
    client, fake, headers, _ = dns
    before = copy.deepcopy(fake.zones['tpl.test']['rrsets'])
    client.post('/domains/%s/dns/template' % D5, headers=headers['root'],
                json={'dry_run': False, 'confirm': 'tpl.test', 'mail': True})
    assert fake.zones['tpl.test']['rrsets'][('tpl.test', 'NS')] \
        == before[('tpl.test', 'NS')]
    assert fake.zones['tpl.test']['rrsets'][('tpl.test', 'SOA')] \
        == before[('tpl.test', 'SOA')]


def test_server_template_crud_is_superadmin_only(dns):
    client, _, headers, _ = dns
    assert client.get('/admin/dns/template', headers=headers['c1']).status_code == 403
    data = client.get('/admin/dns/template', headers=headers['root']).json()
    assert len(data['rows']) == 19 and '<mailhost>' in data['placeholders']
    rows = [{k: v for k, v in row.items() if k != 'id'} for row in data['rows']]
    rows.append({'label': 'ftp', 'type': 'CNAME', 'content': '<domain>',
                 'ttl': 3600, 'service': 'web', 'enabled': True})
    saved = client.put('/admin/dns/template', headers=headers['root'], json={'rows': rows})
    assert saved.status_code == 200 and len(saved.json()['rows']) == 20
    preview = client.post('/domains/%s/dns/template' % D5, headers=headers['root'],
                          json={'dry_run': True}).json()
    assert ('ftp.tpl.test', 'CNAME') in {(i['name'], i['type']) for i in preview['changes']}
    reset = client.post('/admin/dns/template/reset', headers=headers['root'])
    assert len(reset.json()['rows']) == 19


def test_server_template_rejects_bad_rows(dns):
    client, _, headers, _ = dns
    for row in ({'label': 'x', 'type': 'A', 'content': '<nope>'},
                {'label': '@', 'type': 'CNAME', 'content': '<domain>'},
                {'label': 'x', 'type': 'A', 'content': 'not-an-ip'},
                {'label': 'bad label', 'type': 'A', 'content': '<ip>'},
                {'label': 'x', 'type': 'NS', 'content': 'ns.example.com'}):
        response = client.put('/admin/dns/template', headers=headers['root'],
                              json={'rows': [row]})
        assert response.status_code == 422, row


def test_apply_all_previews_then_needs_confirmation(dns, monkeypatch):
    client, fake, headers, _ = dns
    monkeypatch.setattr(dns_api, 'load_dns_config',
                        lambda path=None: {'nameservers': ['ns1.panel.test'],
                                           'public_ip': '192.0.2.50'})
    preview = client.post('/admin/dns/template/apply', headers=headers['root'],
                          json={'dry_run': True}).json()
    by_host = {item['hostname']: item for item in preview['domains']}
    assert by_host['nozone.example.com']['status'] == 'zone_missing'
    assert by_host['tpl.test']['status'] == 'ok'
    assert 'nozone.example.com' not in fake.zones
    assert client.post('/admin/dns/template/apply', headers=headers['root'],
                       json={'dry_run': False}).status_code == 422
    assert client.post('/admin/dns/template/apply', headers=headers['c1'],
                       json={'dry_run': True}).status_code == 403
    done = client.post('/admin/dns/template/apply', headers=headers['root'],
                       json={'dry_run': False, 'confirm': 'UYGULA'}).json()
    assert 'nozone.example.com' in fake.zones
    assert ('www.tpl.test', 'CNAME') in fake.zones['tpl.test']['rrsets']
    # demo.test apex A points elsewhere: reported as a conflict and left alone.
    demo = next(item for item in done['domains'] if item['hostname'] == 'demo.test')
    assert demo['summary']['conflict'] >= 1
    assert fake.zones['demo.test']['rrsets'][('demo.test', 'A')]['records'][0]['content'] \
        == '10.0.0.5'


def test_bootstrap_creates_zone_and_web_records(dns, monkeypatch):
    client, fake, _headers, dsn = dns
    monkeypatch.setattr(dns_api, 'load_dns_config',
                        lambda path=None: {'nameservers': ['ns1.panel.test'],
                                           'public_ip': '192.0.2.50'})
    result = client.app.state.dns_bootstrap(D2)
    assert result['status'] == 'ok' and result['zone_created'] is True
    rrsets = fake.zones['nozone.example.com']['rrsets']
    assert rrsets[('nozone.example.com', 'A')]['records'][0]['content'] == '192.0.2.50'
    assert ('www.nozone.example.com', 'CNAME') in rrsets
    # mail is not active for this domain: no MX/SPF is published
    assert ('nozone.example.com', 'MX') not in rrsets
    assert ('nozone.example.com', 'TXT') not in rrsets
    assert audit_events(dsn, D2)[-1][0] == 'dns.template.bootstrap'
    # subdomains and non-builtin domains are skipped
    assert client.app.state.dns_bootstrap(D4)['status'] in ('ok', 'skipped')


def test_bootstrap_adds_mail_rows_when_mail_is_active(dns, monkeypatch):
    client, fake, _headers, dsn = dns
    monkeypatch.setattr(dns_api, 'load_dns_config',
                        lambda path=None: {'nameservers': ['ns1.panel.test'],
                                           'public_ip': '192.0.2.50'})
    with connect(dsn) as db:
        db.execute('UPDATE domains SET mail_enabled=true WHERE id=%s', (D2,))
    client.app.state.mail_dns_values = lambda host: {
        'mail_host': 'cp1.panel.test', 'selector': 'mail', 'public_key': 'MIIBIjANBgkq'}
    assert client.app.state.dns_bootstrap(D2)['status'] == 'ok'
    rrsets = fake.zones['nozone.example.com']['rrsets']
    assert rrsets[('nozone.example.com', 'MX')]['records'][0]['content'] == '10 cp1.panel.test.'
    assert ('mail._domainkey.nozone.example.com', 'TXT') in rrsets
    assert ('webmail.nozone.example.com', 'A') in rrsets
    # idempotent: a second run changes nothing
    assert client.app.state.dns_bootstrap(D2)['applied'] == 0


def test_unauthenticated_request_is_401(dns):
    client, _, _, _ = dns
    assert client.get('/domains/%s/dns' % D1).status_code == 401


def test_helper_calls_never_include_secrets(dns):
    client, fake, headers, _ = dns
    create(client, headers['root'])
    for _action, payload in fake.calls:
        text = json.dumps(payload).lower()
        assert 'api-key' not in text and 'password' not in text


def test_deleted_domain_is_404(dns):
    client, _, headers, dsn = dns
    with connect(dsn) as db:
        db.execute("UPDATE domains SET status='deleted', deleted_at=now() WHERE id=%s",
                   (D1,))
    assert get(client, headers['root']).status_code == 404


def test_suspended_subscription_still_readable(dns):
    client, _, headers, dsn = dns
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET status='suspended', suspended_at=now()"
                   ' WHERE id=%s', (SUB2,))
    assert get(client, headers['root'], D3).status_code == 200


def test_record_ids_are_stable_between_reads(dns):
    client, _, headers, _ = dns
    first = [record['id'] for record in get(client, headers['root']).json()['records']]
    second = [record['id'] for record in get(client, headers['root']).json()['records']]
    assert first == second
    assert len(set(first)) == len(first)


def test_record_id_survives_ttl_change(dns):
    client, _, headers, _ = dns
    record = find_record(client, headers['root'], D1, 'A')
    response = client.patch('/domains/%s/dns/records/%s' % (D1, record['id']),
                            headers=headers['root'], json={'ttl': 600})
    assert response.status_code == 200
    assert response.json()['record']['id'] == record['id']


def test_patch_renames_record_between_names(dns):
    client, fake, headers, _ = dns
    record = find_record(client, headers['root'], D1, 'A')
    response = client.patch('/domains/%s/dns/records/%s' % (D1, record['id']),
                            headers=headers['root'], json={'name': 'www2'})
    assert response.status_code == 200
    assert response.json()['record']['name'] == 'www2.demo.test'
    assert ('www2.demo.test', 'A') in fake.zones['demo.test']['rrsets']


def test_serials_bump_after_each_write(dns):
    client, fake, headers, _ = dns
    before = fake.zones['demo.test']['serial']
    create(client, headers['root'], name='one')
    after = fake.zones['demo.test']['serial']
    assert after > before


def test_audit_detail_has_no_full_txt_content(dns):
    client, _, headers, dsn = dns
    create(client, headers['root'], name='secret', type='TXT',
           content='token=abcdef123456')
    _event, detail = audit_events(dsn)[-1]
    assert 'token=abcdef' not in json.dumps(detail)


def test_empty_zone_list_means_missing_zone(dns):
    client, fake, headers, _ = dns
    fake.zones.clear()
    data = get(client, headers['root']).json()
    assert data['zone']['exists'] is False
    assert data['warnings'][0]['code'] == 'zone_missing'


def test_root_helper_runs_standalone(tmp_path):
    """dns_api.py is installed alone as /usr/local/sbin/cloudpanel-dns: it must
    not import sibling modules at import time (production outage 2026-11-23)."""
    import shutil
    import subprocess
    import sys
    target = tmp_path / 'cloudpanel-dns'
    shutil.copy(dns_api.__file__, target)
    proc = subprocess.run([sys.executable, '-I', str(target), 'nope'], input=b'{}',
                          capture_output=True, timeout=30)
    assert b'ModuleNotFoundError' not in proc.stderr, proc.stderr
    assert b'Unsupported action' in proc.stdout


def test_template_same_dkim_key_with_other_tags_is_not_a_conflict(dns, monkeypatch):
    client, _, headers, dsn = dns
    with connect(dsn) as db:
        db.execute('UPDATE domains SET mail_enabled=true WHERE id=%s', (D5,))
    client.app.state.mail_dns_values = lambda host: {
        'mail_host': 'cp1.panel.test', 'selector': 'mail', 'public_key': 'MIIBIjANBgkq'}
    create(client, headers['root'], domain=D5, name='mail._domainkey', type='TXT',
           content='v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkq')
    preview = client.post('/domains/%s/dns/template' % D5, headers=headers['root'],
                          json={'dry_run': True}).json()
    dkim = [item for item in preview['changes'] if item['name'].startswith('mail._domainkey')]
    assert dkim and dkim[0]['action'] == 'skip'


def test_router_refuses_a_foreign_zone(dns):
    """shop.shared.test (SUB1, reseller r1) must never see or write the zone of
    shared.test, which belongs to SUB2 (reseller r2)."""
    client, fake, headers, dsn = dns
    foreign = 'd0000000-0000-4000-8000-000000000009'
    with connect(dsn) as db:
        db.execute('INSERT INTO domains(id,subscription_id,hostname,kind)'
                   ' VALUES(%s,%s,%s,%s)', (foreign, SUB1, 'shop.shared.test', 'addon'))
    for user in ('root', 'r1'):
        data = get(client, headers[user], foreign).json()
        assert data['zone']['exists'] is False and data['records'] == []
    before = copy.deepcopy(fake.zones['shared.test'])
    response = create(client, headers['r1'], domain=foreign, name='shop.shared.test',
                      content='10.6.6.6')
    assert response.status_code == 409
    assert not [payload for action, payload in fake.calls
                if action in ('read', 'apply') and payload.get('zone') == 'shared.test']
    assert fake.zones['shared.test'] == before
    # Switching to builtin must not create a zone nested in the foreign one.
    response = client.put('/domains/%s/dns/mode' % foreign, headers=headers['r1'],
                          json={'mode': 'builtin', 'confirm': 'shop.shared.test'})
    assert response.status_code == 409
    assert 'shop.shared.test' not in fake.zones
    # The owner of shared.test still sees its own zone.
    assert get(client, headers['r2'], D3).json()['zone']['name'] == 'shared.test'
