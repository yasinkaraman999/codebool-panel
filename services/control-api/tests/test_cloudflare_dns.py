"""Cloudflare DNS helper: conversions, digest parity with dns_api, apply plan."""
from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1]))

import cloudflare_dns as cf  # noqa: E402
import dns_api  # noqa: E402

ZONE = 'acmehost.example'
TOKEN = 'cfat_secret_token_value_123'


def rec(rid, rtype, name, content='', **extra):
    return dict({'id': rid, 'type': rtype, 'name': name, 'content': content, 'ttl': 1}, **extra)


SAMPLE = [
    rec('1', 'A', ZONE, '192.0.43.8', proxied=True),
    rec('2', 'A', 'www.' + ZONE, '192.0.43.8', proxied=True),
    rec('3', 'A', 'mail.' + ZONE, '192.0.43.8', proxied=False, ttl=300),
    rec('4', 'MX', ZONE, 'mail.acmehost.example', priority=10, ttl=3600),
    rec('5', 'TXT', ZONE, 'v=spf1 mx -all', ttl=300),
    rec('6', 'TXT', 'default._domainkey.' + ZONE, '"v=DKIM1; k=rsa; p=' + 'A' * 300 + '"', ttl=300),
    rec('7', 'CAA', ZONE, '', data={'flags': 0, 'tag': 'issue', 'value': 'letsencrypt.org'}, ttl=300),
    rec('8', 'SRV', '_imaps._tcp.' + ZONE, '', data={'priority': 0, 'weight': 1, 'port': 993,
                                                    'target': 'mail.acmehost.example'}, ttl=300),
    rec('9', 'HTTPS', ZONE, 'ignored'),
]


class FakeClient:
    def __init__(self, records):
        self.records_list = [dict(r) for r in records]
        self.calls = []

    def __call__(self, credential):  # used as client_factory
        assert credential['token'] == TOKEN
        return self

    def zone_id(self, zone):
        if zone != ZONE:
            raise cf.CfError('zone_not_found', 'nope')
        return 'zid'

    def records(self, zone_id):
        return [dict(r) for r in self.records_list]

    def call(self, method, path, body=None, query=None):
        self.calls.append((method, path.rsplit('/', 1)[-1], body))
        return {'success': True}


@pytest.fixture(autouse=True)
def credential(tmp_path, monkeypatch):
    path = tmp_path / 'default.env'
    path.write_text('CF_API_TOKEN=%s\nCF_ACCOUNT_ID=acct\nCF_ZONES=%s\n' % (TOKEN, ZONE))
    os.chmod(path, 0o600)
    monkeypatch.setattr(cf, 'CRED_DIR', tmp_path)
    monkeypatch.setattr(cf, 'OWNER_UID', os.getuid())
    return path


def test_cloudflare_records_become_canonical_powerdns_content():
    zone = cf.zone_from_records(ZONE, SAMPLE)
    rrsets = {(r['name'], r['type']): r for r in zone['rrsets']}
    assert rrsets[(ZONE + '.', 'MX')]['records'][0]['content'] == '10 mail.acmehost.example.'
    assert rrsets[(ZONE + '.', 'TXT')]['records'][0]['content'] == dns_api._txt('v=spf1 mx -all')
    dkim = rrsets[('default._domainkey.' + ZONE + '.', 'TXT')]['records'][0]['content']
    assert dkim == dns_api._txt('v=DKIM1; k=rsa; p=' + 'A' * 300)   # 255-char chunks
    assert rrsets[(ZONE + '.', 'CAA')]['records'][0]['content'] == '0 issue "letsencrypt.org"'
    assert rrsets[('_imaps._tcp.' + ZONE + '.', 'SRV')]['records'][0]['content'] == '0 1 993 mail.acmehost.example.'
    assert (ZONE + '.', 'HTTPS') not in rrsets                    # unsupported types skipped
    assert rrsets[(ZONE + '.', 'A')]['ttl'] == 300                # TTL 1 (auto) shown as 300
    assert zone['proxied'] == {ZONE + '|A': True, 'www.' + ZONE + '|A': True}


def test_round_trip_content():
    for rtype, content in [('A', '1.2.3.4'), ('CNAME', 'x.example.com.'), ('MX', '10 mail.x.com.'),
                           ('TXT', dns_api._txt('hello "world"')), ('SRV', '0 1 993 mail.x.com.'),
                           ('CAA', '0 issue "letsencrypt.org"')]:
        body = cf.to_cloudflare('n.' + ZONE, rtype, content)
        assert cf.to_pdns(dict(body, ttl=300)) == content, rtype


def test_digest_matches_dns_api_exactly():
    zone = cf.zone_from_records(ZONE, SAMPLE)
    assert cf.snapshot_digest(zone) == dns_api.snapshot_digest(dns_api.parse_zone(zone))


def test_read_and_list(credential):
    fake = FakeClient(SAMPLE)
    out = cf.verb_read({'zone': ZONE}, client_factory=fake)
    assert out['status'] == 'ok' and out['zone']['kind'] == 'Cloudflare'
    assert cf.verb_list({}, client_factory=fake)['zones'][0]['name'] == ZONE
    with pytest.raises(cf.CfError) as err:
        cf.verb_read({'zone': 'other.com'}, client_factory=fake)
    assert err.value.code == 'zone_not_found'   # not in CF_ZONES


def _apply(changes, records=SAMPLE, digest=True):
    fake = FakeClient(records)
    payload = {'zone': ZONE, 'changes': changes}
    if digest:
        payload['digest'] = cf.snapshot_digest(cf.zone_from_records(ZONE, records))
    out = cf.verb_apply(payload, client_factory=fake)
    return out, fake.calls


def test_replace_keeps_matching_records_and_proxied_state():
    out, calls = _apply([{'name': ZONE, 'type': 'A', 'op': 'replace', 'ttl': 300,
                          'records': [{'content': '192.0.43.8'}, {'content': '1.1.1.1'}]}])
    assert out['status'] == 'ok'
    assert calls == [('POST', 'dns_records', {'type': 'A', 'name': ZONE, 'content': '1.1.1.1',
                                              'ttl': 1, 'proxied': True})]


def test_new_records_default_proxy_rules():
    _, calls = _apply([
        {'name': 'www.' + ZONE, 'type': 'AAAA', 'op': 'replace', 'ttl': 300, 'records': [{'content': '::1'}]},
        {'name': 'mail2.' + ZONE, 'type': 'A', 'op': 'replace', 'ttl': 300, 'records': [{'content': '1.2.3.4'}]},
        {'name': ZONE, 'type': 'TXT', 'op': 'replace', 'ttl': 600, 'records': [{'content': dns_api._txt('v=spf1 a -all')}]},
    ])
    posts = {(b['name'], b['type']): b for m, _i, b in calls if m == 'POST'}
    assert posts[('www.' + ZONE, 'AAAA')]['proxied'] is True and posts[('www.' + ZONE, 'AAAA')]['ttl'] == 1
    assert posts[('mail2.' + ZONE, 'A')]['proxied'] is False and posts[('mail2.' + ZONE, 'A')]['ttl'] == 300
    assert 'proxied' not in posts[(ZONE, 'TXT')]                     # never proxied
    assert ('DELETE', '5', None) in calls                             # old SPF replaced


def test_deletes_run_first_and_stale_is_refused():
    _, calls = _apply([{'name': 'mail.' + ZONE, 'type': 'CNAME', 'op': 'replace', 'ttl': 300,
                        'records': [{'content': 'x.example.com.'}]},
                       {'name': 'mail.' + ZONE, 'type': 'A', 'op': 'delete'}])
    assert [c[0] for c in calls] == ['DELETE', 'POST']
    with pytest.raises(cf.CfError) as err:
        cf.verb_apply({'zone': ZONE, 'digest': 'f' * 64, 'changes': [
            {'name': ZONE, 'type': 'A', 'op': 'delete'}]}, client_factory=FakeClient(SAMPLE))
    assert err.value.code == 'stale'


@pytest.mark.parametrize('change', [
    {'name': 'evil.com', 'type': 'A', 'op': 'delete'},
    {'name': ZONE, 'type': 'SOA', 'op': 'delete'},
    {'name': ZONE, 'type': 'A', 'op': 'replace', 'ttl': 5, 'records': [{'content': '1.1.1.1'}]},
])
def test_invalid_changes(change):
    with pytest.raises(cf.CfError) as err:
        _apply([change], digest=False)
    assert err.value.code == 'invalid'


def test_main_never_leaks_the_token(monkeypatch, capsys):
    def boom(payload):
        raise RuntimeError('token=' + TOKEN)
    monkeypatch.setitem(cf.ACTIONS, 'read', boom)
    monkeypatch.setattr(sys, 'stdin', type('S', (), {'buffer': io.BytesIO(b'{"zone":"acmehost.example"}')})())
    assert cf.main(['read']) == 1
    out = capsys.readouterr().out
    assert TOKEN not in out and json.loads(out)['code'] == 'cf_error'


def test_credential_file_must_be_private(tmp_path, monkeypatch):
    path = tmp_path / 'loose.env'
    path.write_text('CF_API_TOKEN=x\n')
    os.chmod(path, 0o644)
    with pytest.raises(cf.CfError) as err:
        cf.load_credential('loose')
    assert err.value.code == 'cf_config'
    monkeypatch.setattr(cf, 'OWNER_UID', os.getuid() + 1)   # not owned by the expected uid
    os.chmod(path, 0o600)
    with pytest.raises(cf.CfError):
        cf.load_credential('loose')
    with pytest.raises(cf.CfError):
        cf.load_credential('../etc/passwd')
