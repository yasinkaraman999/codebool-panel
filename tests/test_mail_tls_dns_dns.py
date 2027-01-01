"""Offline tests for ops/mail-server/dns.py (fake Cloudflare transport)."""
from __future__ import annotations

import importlib.util
import os
import re
import stat
import sys
import urllib.parse
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DNS = ROOT / 'ops' / 'mail-server' / 'dns.py'
TOKEN = 'cf-token-SECRET-9f3a'


def load_dns():
    loader = SourceFileLoader('mail_dns', str(DNS))
    spec = importlib.util.spec_from_loader('mail_dns', loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def mod():
    return load_dns()


class FakeCloudflare:
    """Minimal transport that behaves like the DNS record endpoints."""

    def __init__(self, records=None):
        self.records = [dict(rec) for rec in (records or [])]
        self.calls = []
        self.seq = 0

    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        parsed = urllib.parse.urlparse(path)
        query = urllib.parse.parse_qs(parsed.query)
        if parsed.path == '/zones':
            return 200, {'success': True,
                         'result': [{'id': 'z1', 'name': 'acmehost.example'}]}
        if parsed.path == '/zones/z1/dns_records':
            if method == 'GET':
                name = query.get('name', [None])[0]
                out = [rec for rec in self.records
                       if name is None or rec.get('name') == name]
                return 200, {'success': True, 'result': out}
            if method == 'POST':
                self.seq += 1
                record = dict(body)
                record['id'] = 'r%d' % self.seq
                self.records.append(record)
                return 200, {'success': True, 'result': record}
        match = re.match(r'/zones/z1/dns_records/([^/]+)$', parsed.path)
        if match:
            record_id = match.group(1)
            if method == 'PUT':
                for index, rec in enumerate(self.records):
                    if rec.get('id') == record_id:
                        updated = dict(body)
                        updated['id'] = record_id
                        self.records[index] = updated
                        return 200, {'success': True, 'result': updated}
            if method == 'DELETE':
                self.records = [rec for rec in self.records
                                if rec.get('id') != record_id]
                return 200, {'success': True, 'result': {'id': record_id}}
        return 404, {'success': False,
                     'errors': [{'code': 81044, 'message': 'not found'}]}

    def writes(self):
        return [call for call in self.calls if call[0] != 'GET']


def api(mod, transport):
    return mod.CloudflareAPI(TOKEN, 'acmehost.example', transport=transport)


def plan(mod, transport, **kwargs):
    return mod.build_plan(api(mod, transport), 'z1', 'acmehost.example',
                          'mail.acmehost.example', dkim_txt='v=DKIM1; k=rsa; p=ABC',
                          **kwargs)


def test_plan_is_read_only_and_creates_the_four_records(mod):
    fake = FakeCloudflare()
    result = plan(mod, fake)
    assert [rec['action'] for rec in result['records']] == [
        'create', 'create', 'create', 'create']
    assert fake.writes() == []
    types = {(rec['name'], rec['type']) for rec in result['records']}
    assert ('acmehost.example', 'MX') in types
    assert ('acmehost.example', 'TXT') in types
    assert ('mail._domainkey.acmehost.example', 'TXT') in types
    assert ('_dmarc.acmehost.example', 'TXT') in types


def test_apply_is_dry_run_without_confirm(mod):
    fake = FakeCloudflare()
    result = plan(mod, fake)
    mod.execute_plan(api(mod, fake), 'z1', result, writing=False)
    assert fake.writes() == []


def test_apply_with_confirm_writes_then_is_idempotent(mod):
    fake = FakeCloudflare()
    first = plan(mod, fake)
    mod.execute_plan(api(mod, fake), 'z1', first, writing=True)
    assert len(fake.records) == 4
    writes_after_first = len(fake.writes())
    second = plan(mod, fake)
    assert all(rec['action'] == 'unchanged' for rec in second['records'])
    mod.execute_plan(api(mod, fake), 'z1', second, writing=True)
    assert len(fake.writes()) == writes_after_first
    assert len(fake.records) == 4


def test_existing_mx_is_protected_without_force(mod):
    fake = FakeCloudflare([{'id': 'mx1', 'type': 'MX',
                            'name': 'acmehost.example',
                            'content': 'mx.mailcow.example', 'priority': 10}])
    result = plan(mod, fake)
    assert result['records'][0]['action'] == 'conflict'
    assert mod.plan_exit_code(result) == 1
    with pytest.raises(ValueError):
        mod.execute_plan(api(mod, fake), 'z1', result, writing=True)
    assert fake.writes() == []

    forced = plan(mod, fake, force_mx=True)
    assert forced['records'][0]['action'] == 'update'
    mod.execute_plan(api(mod, fake), 'z1', forced, writing=True)
    mx = [rec for rec in fake.records if rec['type'] == 'MX']
    assert len(mx) == 1 and mx[0]['content'] == 'mail.acmehost.example'


def test_existing_spf_is_protected_unless_forced(mod):
    fake = FakeCloudflare([{'id': 't1', 'type': 'TXT',
                            'name': 'acmehost.example',
                            'content': 'v=spf1 include:other.example -all'}])
    result = plan(mod, fake)
    spf = [rec for rec in result['records'] if rec['key'] == 'spf'][0]
    assert spf['action'] == 'conflict'
    forced = plan(mod, fake, force=True)
    spf = [rec for rec in forced['records'] if rec['key'] == 'spf'][0]
    assert spf['action'] == 'update'


def test_apex_a_records_are_never_planned_or_written(mod):
    fake = FakeCloudflare([{'id': 'a1', 'type': 'A',
                            'name': 'acmehost.example',
                            'content': '203.0.113.10'}])
    result = plan(mod, fake)
    assert all(rec['type'] != 'A' for rec in result['records'])
    mod.execute_plan(api(mod, fake), 'z1', result, writing=True)
    assert all((body or {}).get('type') != 'A'
               for _, _, body in fake.writes())
    assert any(rec['type'] == 'A' for rec in fake.records)


def test_missing_dkim_blocks_apply(mod):
    fake = FakeCloudflare()
    result = mod.build_plan(api(mod, fake), 'z1', 'acmehost.example',
                            'mail.acmehost.example', dkim_txt=None)
    dkim = [rec for rec in result['records'] if rec['key'] == 'dkim'][0]
    assert dkim['action'] == 'blocked'
    assert mod.plan_exit_code(result) == 1


def test_optional_autodiscover_and_autoconfig(mod):
    fake = FakeCloudflare()
    result = plan(mod, fake, autodiscover=True, autoconfig=True)
    names = {rec['name'] for rec in result['records']}
    assert 'autodiscover.acmehost.example' in names
    assert 'autoconfig.acmehost.example' in names


def test_delete_only_removes_managed_records(mod):
    fake = FakeCloudflare([
        {'id': 'a1', 'type': 'A', 'name': 'acmehost.example',
         'content': '203.0.113.10'},
        {'id': 'mx1', 'type': 'MX', 'name': 'acmehost.example',
         'content': 'mail.acmehost.example', 'priority': 10},
        {'id': 'spf', 'type': 'TXT', 'name': 'acmehost.example',
         'content': 'v=spf1 mx a -all'},
        {'id': 'dk1', 'type': 'TXT',
         'name': 'mail._domainkey.acmehost.example',
         'content': 'v=DKIM1; k=rsa; p=ABC'},
        {'id': 'dm1', 'type': 'TXT', 'name': '_dmarc.acmehost.example',
         'content': 'v=DMARC1; p=quarantine'},
        {'id': 'other', 'type': 'TXT', 'name': '_dmarc.acmehost.example',
         'content': 'google-site-verification=xyz'},
    ])
    removals = mod.delete_plan(api(mod, fake), 'z1', 'acmehost.example',
                               'mail.acmehost.example')
    ids = {rec['id'] for rec in removals['records']}
    assert ids == {'mx1', 'spf', 'dk1', 'dm1'}
    assert 'a1' not in ids and 'other' not in ids


def test_plan_output_has_ptr_guidance_and_redacts_token(mod, capsys):
    fake = FakeCloudflare()
    result = plan(mod, fake)
    mod.print_plan(result, writing=False)
    out = capsys.readouterr()
    text = out.out + out.err
    assert 'PTR' in text and 'dig -x' in text
    assert TOKEN not in text


def test_cli_does_not_print_the_token(mod, tmp_path, monkeypatch, capsys):
    env_file = tmp_path / 'cf.env'
    env_file.write_text('CLOUDFLARE_API_TOKEN=%s\n'
                        'CLOUDFLARE_ACCOUNT_ID=acc\n'
                        'CLOUDFLARE_ZONE_NAME=acmehost.example\n' % TOKEN)
    env_file.chmod(stat.S_IRUSR | stat.S_IWUSR)
    monkeypatch.setenv('CLOUDPANEL_MAIL_TEST', '1')
    fake = FakeCloudflare()
    real = mod.CloudflareAPI

    def factory(token, zone_name):
        return real(token, zone_name, transport=fake)

    monkeypatch.setattr(mod, 'CloudflareAPI', factory)
    rc = mod.main(['plan', '--domain', 'acmehost.example',
                   '--dkim-txt', 'v=DKIM1; k=rsa; p=ABC',
                   '--env-file', str(env_file)])
    captured = capsys.readouterr()
    assert rc == 0
    assert TOKEN not in captured.out + captured.err


def test_env_loader_rejects_symlink_and_missing_keys(mod, tmp_path):
    target = tmp_path / 'real.env'
    target.write_text('CLOUDFLARE_API_TOKEN=x\n')
    link = tmp_path / 'link.env'
    link.symlink_to(target)
    with pytest.raises(mod.ConfigError):
        mod.load_env(str(link))

    missing = tmp_path / 'missing.env'
    missing.write_text('CLOUDFLARE_ZONE_NAME=acmehost.example\n')
    missing.chmod(0o600)
    os.environ['CLOUDPANEL_MAIL_TEST'] = '1'
    try:
        with pytest.raises(mod.ConfigError):
            mod.load_env(str(missing))
    finally:
        os.environ.pop('CLOUDPANEL_MAIL_TEST', None)


def test_cli_delete_requires_matching_confirm(mod, tmp_path, monkeypatch, capsys):
    env_file = tmp_path / 'cf.env'
    env_file.write_text('CLOUDFLARE_API_TOKEN=%s\n'
                        'CLOUDFLARE_ACCOUNT_ID=acc\n'
                        'CLOUDFLARE_ZONE_NAME=acmehost.example\n' % TOKEN)
    env_file.chmod(0o600)
    monkeypatch.setenv('CLOUDPANEL_MAIL_TEST', '1')
    fake = FakeCloudflare()
    real = mod.CloudflareAPI
    monkeypatch.setattr(mod, 'CloudflareAPI',
                        lambda token, zone: real(token, zone, transport=fake))
    rc = mod.main(['delete', '--domain', 'acmehost.example',
                   '--confirm', 'other.example',
                   '--env-file', str(env_file)])
    assert rc == 2
    assert fake.writes() == []


def test_cloudflare_quoted_txt_is_unwrapped(mod):
    record = {'content': '"v=spf1 +a +mx -all"'}
    assert mod._record_content(record) == 'v=spf1 +a +mx -all'
    fake = FakeCloudflare([{'id': 't1', 'type': 'TXT',
                            'name': 'acmehost.example',
                            'content': '"v=spf1 +a +mx -all"'}])
    result = plan(mod, fake)
    spf = [rec for rec in result['records'] if rec['key'] == 'spf'][0]
    # A quoted existing record must be recognised as managed, not duplicated.
    assert spf['action'] == 'conflict'


def test_only_filter_plans_just_the_requested_record(mod):
    fake = FakeCloudflare()
    result = plan(mod, fake, only={'dkim'})
    assert [rec['key'] for rec in result['records']] == ['dkim']
    assert mod.plan_exit_code(result) == 0


def test_dkim_file_is_canonicalised(tmp_path, mod):
    key = ('mail._domainkey IN TXT ( "v=DKIM1; h=sha256; k=rsa; "\n'
           '  "p=AQIDBAUG" )  ; ----- DKIM key mail for example.com\n')
    path = tmp_path / 'mail.txt'
    path.write_text(key)
    value = mod.dkim_value('acmehost.example', 'mail', dkim_file=str(path))
    assert value == 'v=DKIM1; k=rsa; p=AQIDBAUG'
