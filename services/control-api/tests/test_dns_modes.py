"""Per-domain DNS mode: builtin / cloudflare / external routing and switching.

Reuses the PostgreSQL fixture and in-memory PowerDNS fake of test_dns_api; a
second fake stands in for the Cloudflare helper so every call is attributable
to exactly one provider.
"""
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import dns_api
from database import connect
from tests.test_dns_api import (  # noqa: F401 - pg_dsn is a fixture
    D1, D2, TOKENS, FakeDns, auth, pg_dsn, rr, seed_database, seed_zones, zone_doc)


class FakePdns(FakeDns):
    def __call__(self, action, payload):
        if action == 'create':
            self.calls.append((action, dict(payload)))
            name = payload['zone']
            self.zones[name] = dns_api.parse_zone(zone_doc(name, [
                rr(name, 'NS', 3600, 'cp1-ns1.example.net.', 'cp1-ns2.example.net.'),
                rr(name, 'SOA', 3600, 'cp1-ns1.example.net. hostmaster.%s. 1 10800 3600 604800 3600' % name)]))
            return {'status': 'ok', 'created': True}
        return super().__call__(action, payload)


@pytest.fixture
def modes(pg_dsn, tmp_path, monkeypatch):
    config = tmp_path / 'dns.json'
    config.write_text(json.dumps({'nameservers': ['cp1-ns1.example.net', 'cp1-ns2.example.net'],
                                  'public_ip': '192.0.43.8'}))
    monkeypatch.setattr(dns_api, 'DNS_CONFIG', str(config))
    pdns = FakePdns(seed_zones())
    cloud = FakeDns({'demo.test': zone_doc('demo.test', [rr('demo.test', 'A', 300, '192.0.43.8')])})
    seed_database(pg_dsn)
    app = FastAPI()
    dns_api.install_dns(app, lambda: connect(pg_dsn), auth(pg_dsn), helper=pdns, cf_helper=cloud)
    with TestClient(app) as client:
        headers = {name: {'Authorization': 'Bearer ' + name} for name in TOKENS}
        yield client, pdns, cloud, headers, pg_dsn


def set_mode(client, headers, mode, domain=D1, confirm='demo.test', user='root', **extra):
    return client.put('/domains/%s/dns/mode' % domain, headers=headers[user],
                      json=dict({'mode': mode, 'confirm': confirm}, **extra))


def test_default_is_builtin_with_our_nameservers(modes):
    client, pdns, cloud, headers, _dsn = modes
    body = client.get('/domains/%s/dns' % D1, headers=headers['root']).json()
    assert body['dns']['mode'] == 'builtin'
    assert body['dns']['nameservers'] == ['cp1-ns1.example.net', 'cp1-ns2.example.net']
    assert cloud.calls == [] and pdns.calls


def test_switch_to_cloudflare_routes_reads_and_writes(modes):
    client, pdns, cloud, headers, dsn = modes
    response = set_mode(client, headers, 'cloudflare', credential='default')
    assert response.status_code == 200, response.text
    assert response.json() == {'mode': 'cloudflare', 'credential': 'default', 'zone_created': False}
    pdns.calls.clear(); cloud.calls.clear()
    body = client.get('/domains/%s/dns' % D1, headers=headers['root']).json()
    assert body['dns']['mode'] == 'cloudflare' and body['zone']['name'] == 'demo.test'
    assert pdns.calls == []
    assert all(payload.get('credential') == 'default' for _a, payload in cloud.calls)
    created = client.post('/domains/%s/dns/records' % D1, headers=headers['root'],
                          json={'name': 'mail.demo.test', 'type': 'A', 'content': '192.0.43.8'})
    assert created.status_code == 201, created.text
    assert 'apply' in [a for a, _p in cloud.calls] and pdns.calls == []
    with connect(dsn) as db:
        row = db.execute('SELECT dns_mode,dns_credential FROM domains WHERE id=%s', (D1,)).fetchone()
        event = db.execute("SELECT detail FROM subscription_events WHERE event='dns.mode.set'").fetchone()
    assert (row['dns_mode'], row['dns_credential']) == ('cloudflare', 'default')
    assert event['detail']['to'] == 'cloudflare'


def test_cloudflare_without_the_zone_is_refused(modes):
    client, _pdns, _cloud, headers, dsn = modes
    response = set_mode(client, headers, 'cloudflare', domain=D2, confirm='nozone.example.com', user='root')
    assert response.status_code == 422
    with connect(dsn) as db:
        assert db.execute('SELECT dns_mode FROM domains WHERE id=%s', (D2,)).fetchone()['dns_mode'] == 'builtin'


def test_builtin_creates_the_zone_when_missing(modes):
    client, pdns, _cloud, headers, _dsn = modes
    response = set_mode(client, headers, 'builtin', domain=D2, confirm='nozone.example.com')
    assert response.status_code == 200 and response.json()['zone_created'] is True
    assert ('create', {'zone': 'nozone.example.com'}) in pdns.calls
    body = client.get('/domains/%s/dns' % D2, headers=headers['root']).json()
    assert body['zone']['exists'] is True


def test_external_mode_shows_expected_records_and_refuses_writes(modes, monkeypatch):
    client, pdns, cloud, headers, _dsn = modes
    assert set_mode(client, headers, 'external').status_code == 200
    monkeypatch.setattr(dns_api.socket, 'getaddrinfo', lambda host, *_a: [
        (None, None, None, None, ('192.0.43.8' if host == 'demo.test' else '1.2.3.4', 0))])
    pdns.calls.clear(); cloud.calls.clear()
    body = client.get('/domains/%s/dns' % D1, headers=headers['root']).json()
    assert body['dns']['mode'] == 'external' and body['capabilities']['can_edit'] is False
    expected = {item['name']: item for item in body['expected']}
    assert expected['demo.test']['ok'] is True and expected['www.demo.test']['ok'] is False
    assert body['warnings']
    write = client.post('/domains/%s/dns/records' % D1, headers=headers['root'],
                        json={'name': 'x.demo.test', 'type': 'A', 'content': '1.1.1.1'})
    assert write.status_code == 409
    assert pdns.calls == [] and cloud.calls == []


@pytest.mark.parametrize('kwargs,status', [
    ({'mode': 'cloudflare', 'confirm': 'wrong.test'}, 422),
    ({'mode': 'builtin', 'credential': 'default'}, 422),
    ({'mode': 'cloudflare', 'credential': '../x'}, 422),
])
def test_mode_switch_validation(modes, kwargs, status):
    client, _pdns, _cloud, headers, _dsn = modes
    body = dict({'confirm': 'demo.test'}, **kwargs)
    response = client.put('/domains/%s/dns/mode' % D1, headers=headers['root'], json=body)
    assert response.status_code == status, response.text


def test_customers_cannot_switch_modes(modes):
    client, _pdns, _cloud, headers, _dsn = modes
    assert set_mode(client, headers, 'external', user='c1').status_code == 403


def test_subdomain_record_is_added_to_the_parent_zone(modes):
    client, pdns, cloud, headers, _dsn = modes
    assert set_mode(client, headers, 'cloudflare', credential='default').status_code == 200
    ensure = client.app.state.dns_ensure_host
    cloud.calls.clear()
    assert ensure(D1, 'node.demo.test') == 'created'
    applied = [payload for action, payload in cloud.calls if action == 'apply']
    assert applied and any('node.demo.test' in json.dumps(p) for p in applied)
    assert pdns.calls == [] or all(a != 'apply' for a, _p in pdns.calls)
    # a second call finds the record and leaves it alone
    assert ensure(D1, 'node.demo.test') == 'exists'


def test_subdomain_record_skips_external_parents(modes):
    client, _pdns, cloud, headers, _dsn = modes
    assert set_mode(client, headers, 'external').status_code == 200
    cloud.calls.clear()
    assert client.app.state.dns_ensure_host(D1, 'node.demo.test') == 'external'
    assert cloud.calls == []


def test_only_superadmin_names_a_cloudflare_credential(modes):
    client, _pdns, _cloud, headers, dsn = modes
    response = set_mode(client, headers, 'cloudflare', user='r1', credential='other-tenant')
    assert response.status_code == 403
    with connect(dsn) as db:
        assert db.execute('SELECT dns_mode FROM domains WHERE id=%s',
                          (D1,)).fetchone()['dns_mode'] == 'builtin'
    assert set_mode(client, headers, 'cloudflare', user='r1').status_code == 200
    assert set_mode(client, headers, 'cloudflare', user='r1',
                    credential='default').status_code == 200


def test_reseller_keeps_the_credential_the_superadmin_chose(modes, monkeypatch):
    client, _pdns, cloud, headers, dsn = modes
    with connect(dsn) as db:
        db.execute("UPDATE domains SET dns_mode='cloudflare',dns_credential='acme'"
                   ' WHERE id=%s', (D1,))
    response = set_mode(client, headers, 'cloudflare', user='r1')
    assert response.status_code == 200, response.text
    assert response.json()['credential'] == 'acme'
    assert set_mode(client, headers, 'cloudflare', user='r1',
                    credential='default').status_code == 403
