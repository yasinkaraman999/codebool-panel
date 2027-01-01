"""Offline contract tests for the root-owned public site DNS helper.

A fake Cloudflare client and an in-memory row store stand in for the network
and PostgreSQL, so validation, idempotency, rollback, adoption safety and
orphan reconcile are proven without a token or a VM. Static checks cover the
sudoers/units surface and the secret-redaction rule.
"""
import importlib.util
import json
from importlib.machinery import SourceFileLoader
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
HELPER = ROOT / 'ops' / 'cloudpanel-site-dns'
UNITS = ROOT / 'ops' / 'systemd'
SUDOERS = (ROOT / 'services/control-api/sudoers').read_text()
DOCS = (ROOT / 'docs/cloudflare.md').read_text()


def load_helper():
    loader = SourceFileLoader('cloudpanel_site_dns', str(HELPER))
    spec = importlib.util.spec_from_loader('cloudpanel_site_dns', loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules['cloudpanel_site_dns'] = module
    spec.loader.exec_module(module)
    return module


site_dns = load_helper()
SITE = '11111111-1111-1111-1111-111111111111'
OTHER = '22222222-2222-2222-2222-222222222222'
ZONES = ('acmehost.example',)


class FakeApi:
    def __init__(self, records=None, fail_post=False):
        self.records = list(records or [])
        self.fail_post = fail_post
        self.posts = []
        self.deletes = []
        self._next = 0

    def zone(self):
        return {'id': 'zone-1', 'name': 'acmehost.example'}

    def find_tunnel(self, name=None):
        return {'id': 'tid', 'name': name or 'cloudpanel-acmehost'}

    def mx_targets(self, zone_id):
        return set()

    def dns_records(self, zone_id, name=None, rtype=None):
        rows = self.records
        if name:
            rows = [r for r in rows if r['name'] == name]
        if rtype:
            rows = [r for r in rows if r['type'] == rtype]
        return [dict(r) for r in rows]

    def call(self, method, path, body=None):
        if self.fail_post:
            raise site_dns.cf_api.CloudflareError(500, 1000, 'boom', path)
        self._next += 1
        record = {'id': 'rec%04d' % self._next, 'type': body['type'],
                  'name': body['name'], 'content': body['content'],
                  'proxied': body['proxied'], 'comment': body.get('comment')}
        self.records.append(record)
        self.posts.append(dict(body))
        return dict(record)

    def delete_dns_record(self, zone_id, record_id):
        self.deletes.append(record_id)
        self.records = [r for r in self.records if r['id'] != record_id]


class FakeStore:
    fail_mark = False

    def __init__(self, sites=None):
        self.sites = sites or {
            SITE: {'id': SITE, 'domain': 'dns-test.acmehost.example',
                   'kind': 'php', 'state': 'ready'},
        }
        self._rows = {}

    def site(self, site_id):
        return self.sites.get(site_id)

    def row(self, site_id):
        row = self._rows.get(site_id)
        return dict(row) if row else None

    def by_hostname(self, hostname):
        for row in self._rows.values():
            if row['hostname'] == hostname:
                return dict(row)
        return None

    def reserve(self, site_id, hostname):
        for other, row in self._rows.items():
            if other != site_id and row['hostname'] == hostname:
                raise site_dns.HelperError('taken', 'Hostname is already assigned')
        self._rows[site_id] = {'site_id': site_id, 'hostname': hostname,
                              'record_id': None, 'target': None,
                              'status': 'pending', 'last_error': None}
        return dict(self._rows[site_id])

    def mark_enabled(self, site_id, hostname, record_id, target):
        if self.fail_mark:
            raise RuntimeError('database write failed')
        self._rows[site_id].update(hostname=hostname, record_id=record_id,
                                  target=target, status='enabled',
                                  last_error=None)
        return dict(self._rows[site_id])

    def mark_failed(self, site_id, message):
        self._rows[site_id].update(status='failed', last_error=str(message)[:500])
        return dict(self._rows[site_id])

    def remove(self, site_id):
        self._rows.pop(site_id, None)

    def rows(self):
        return [dict(row) for row in self._rows.values()]

    def hostname_taken(self, hostname, site_id):
        return any(row['hostname'] == hostname and other != site_id
                   for other, row in self._rows.items())

    def site_exists(self, site_id):
        return site_id in self.sites


def make(api=None, store=None, vhost=None):
    return site_dns.SiteDns(api=api or FakeApi(), store=store or FakeStore(),
                            zones=ZONES, vhost=vhost or (lambda _h: True))


# -- hostname policy --------------------------------------------------------

@pytest.mark.parametrize('hostname', [
    'dns-test.acmehost.example', 'a.acmehost.example', 'my-site.acmehost.example',
])
def test_single_label_names_are_accepted(hostname):
    name, zone = site_dns.validate_public_hostname(hostname, ZONES)
    assert name == hostname and zone == 'acmehost.example'


@pytest.mark.parametrize('hostname,code', [
    ('acmehost.example', 'apex'),
    ('mail.acmehost.example', 'protected'),
    ('webmail.acmehost.example', 'protected'),
    ('autoconfig.acmehost.example', 'protected'),
    ('autodiscover.acmehost.example', 'protected'),
    ('cptest.acmehost.example', 'protected'),
    ('*.acmehost.example', 'invalid'),
    ('_dmarc.acmehost.example', 'invalid'),
    ('app.eu.acmehost.example', 'invalid'),
    ('example.org', 'invalid'),
    ('-bad.acmehost.example', 'invalid'),
])
def test_hostname_policy_refuses(hostname, code):
    with pytest.raises(site_dns.HelperError) as error:
        site_dns.validate_public_hostname(hostname, ZONES)
    assert error.value.code == code


def test_custom_allowed_zone_is_honoured():
    name, zone = site_dns.validate_public_hostname('demo.example.net',
                                                   ('example.net',))
    assert name == 'demo.example.net' and zone == 'example.net'


# -- create -----------------------------------------------------------------

def test_create_writes_proxied_cname_with_owned_comment():
    api, store = FakeApi(), FakeStore()
    result = make(api, store).create({'site_id': SITE,
                                      'hostname': 'dns-test.acmehost.example'})
    assert result['status'] == 'enabled' and result['changed'] is True
    assert result['target'] == 'tid.cfargotunnel.com'
    assert api.posts[0]['type'] == 'CNAME'
    assert api.posts[0]['proxied'] is True
    assert api.posts[0]['comment'] == 'cloudpanel-site:' + SITE
    assert store._rows[SITE]['status'] == 'enabled'
    assert store._rows[SITE]['record_id'] == 'rec0001'


def test_create_is_idempotent_without_a_second_write():
    api, store = FakeApi(), FakeStore()
    helper = make(api, store)
    first = helper.create({'site_id': SITE, 'hostname': 'dns-test.acmehost.example'})
    second = helper.create({'site_id': SITE, 'hostname': 'dns-test.acmehost.example'})
    assert first['changed'] is True and second['changed'] is False
    assert len(api.posts) == 1


def test_create_refuses_foreign_existing_record():
    api = FakeApi(records=[{'id': 'manual', 'type': 'A',
                            'name': 'dns-test.acmehost.example',
                            'content': '203.0.113.5', 'proxied': False,
                            'comment': None}])
    store = FakeStore()
    result = make(api, store).create({'site_id': SITE,
                                      'hostname': 'dns-test.acmehost.example'})
    assert result['status'] == 'failed' and result['code'] == 'conflict'
    assert api.posts == [] and store._rows == {}


def test_create_does_not_adopt_an_untagged_matching_cname():
    api = FakeApi(records=[{'id': 'manual', 'type': 'CNAME',
                            'name': 'dns-test.acmehost.example',
                            'content': 'tid.cfargotunnel.com', 'proxied': True,
                            'comment': None}])
    result = make(api, FakeStore()).create(
        {'site_id': SITE, 'hostname': 'dns-test.acmehost.example'})
    assert result['status'] == 'failed' and result['code'] == 'conflict'
    assert api.deletes == []


def test_create_rolls_back_the_row_when_cloudflare_fails():
    api, store = FakeApi(fail_post=True), FakeStore()
    result = make(api, store).create({'site_id': SITE,
                                      'hostname': 'dns-test.acmehost.example'})
    assert result['status'] == 'failed'
    assert store._rows == {}


def test_create_rolls_back_a_created_record_when_the_row_update_fails():
    api, store = FakeApi(), FakeStore()
    store.fail_mark = True
    result = make(api, store).create({'site_id': SITE,
                                      'hostname': 'dns-test.acmehost.example'})
    assert result['status'] == 'failed'
    assert api.records == [] and api.deletes == ['rec0001']
    assert store._rows == {}


def test_create_restores_previous_enabled_row_on_failure():
    api, store = FakeApi(fail_post=True), FakeStore()
    store._rows[SITE] = {'site_id': SITE, 'hostname': 'old.acmehost.example',
                        'record_id': 'oldrec', 'target': 'tid.cfargotunnel.com',
                        'status': 'enabled', 'last_error': None}
    result = make(api, store).create({'site_id': SITE,
                                      'hostname': 'dns-test.acmehost.example'})
    assert result['status'] == 'failed'
    assert store._rows[SITE]['hostname'] == 'old.acmehost.example'
    assert store._rows[SITE]['status'] == 'enabled'


def test_create_refuses_hostname_taken_by_another_site():
    store = FakeStore()
    store._rows[OTHER] = {'site_id': OTHER, 'hostname': 'dns-test.acmehost.example',
                         'record_id': 'x', 'target': 'y',
                         'status': 'enabled', 'last_error': None}
    with pytest.raises(site_dns.HelperError) as error:
        make(FakeApi(), store).create(
            {'site_id': SITE, 'hostname': 'dns-test.acmehost.example'})
    assert error.value.code == 'taken'


def test_create_requires_a_managed_site():
    with pytest.raises(site_dns.HelperError) as error:
        make().create({'site_id': 'not-a-uuid',
                       'hostname': 'dns-test.acmehost.example'})
    assert error.value.code == 'site'


def test_create_requires_ready_site():
    store = FakeStore({SITE: {'id': SITE, 'domain': 'dns-test.acmehost.example',
                              'kind': 'php', 'state': 'pending'}})
    with pytest.raises(site_dns.HelperError) as error:
        make(FakeApi(), store).create(
            {'site_id': SITE, 'hostname': 'dns-test.acmehost.example'})
    assert error.value.code == 'not_ready'


def test_create_requires_a_matching_vhost():
    with pytest.raises(site_dns.HelperError) as error:
        make(vhost=lambda _h: False).create(
            {'site_id': SITE, 'hostname': 'dns-test.acmehost.example'})
    assert error.value.code == 'vhost'


def test_create_defaults_to_site_domain():
    result = make().create({'site_id': SITE})
    assert result['status'] == 'enabled'
    assert result['hostname'] == 'dns-test.acmehost.example'


# -- delete -----------------------------------------------------------------

def test_delete_removes_only_the_owned_record():
    api, store = FakeApi(), FakeStore()
    helper = make(api, store)
    helper.create({'site_id': SITE, 'hostname': 'dns-test.acmehost.example'})
    api.records.append({'id': 'manual', 'type': 'TXT',
                        'name': 'dns-test.acmehost.example', 'content': 'keep',
                        'comment': None})
    result = helper.delete({'site_id': SITE})
    assert result['status'] == 'disabled' and result['removed'] == 1
    assert [r['id'] for r in api.records] == ['manual']
    assert store._rows == {}


def test_delete_is_idempotent_when_nothing_is_recorded():
    result = make().delete({'site_id': SITE})
    assert result['status'] == 'disabled' and result['removed'] == 0


def test_delete_never_touches_a_manual_record_of_another_site():
    api = FakeApi(records=[{'id': 'manual', 'type': 'CNAME',
                            'name': 'dns-test.acmehost.example',
                            'content': 'tid.cfargotunnel.com', 'proxied': True,
                            'comment': 'cloudpanel-site:' + OTHER}])
    store = FakeStore()
    store._rows[SITE] = {'site_id': SITE, 'hostname': 'dns-test.acmehost.example',
                        'record_id': 'x', 'target': 'tid.cfargotunnel.com',
                        'status': 'enabled', 'last_error': None}
    result = make(api, store).delete({'site_id': SITE})
    assert result['status'] == 'disabled' and result['removed'] == 0
    assert [r['id'] for r in api.records] == ['manual']


# -- status / reconcile -----------------------------------------------------

def test_status_reports_enabled():
    api, store = FakeApi(), FakeStore()
    helper = make(api, store)
    helper.create({'site_id': SITE, 'hostname': 'dns-test.acmehost.example'})
    assert helper.status({'site_id': SITE})['status'] == 'enabled'


def test_status_reports_missing_record():
    store = FakeStore()
    store._rows[SITE] = {'site_id': SITE, 'hostname': 'dns-test.acmehost.example',
                        'record_id': 'gone', 'target': 'tid.cfargotunnel.com',
                        'status': 'enabled', 'last_error': None}
    assert make(FakeApi(), store).status({'site_id': SITE})['status'] == 'missing'


def test_reconcile_recreates_a_missing_record():
    api, store = FakeApi(), FakeStore()
    helper = make(api, store)
    helper.create({'site_id': SITE, 'hostname': 'dns-test.acmehost.example'})
    api.records.clear()
    report = helper.reconcile({})
    assert report['recreated'] == 1 and report['failed'] == 0
    assert len(api.records) == 1


def test_reconcile_deletes_orphan_for_deleted_site():
    api = FakeApi(records=[{'id': 'orphan', 'type': 'CNAME',
                            'name': 'gone.acmehost.example',
                            'content': 'tid.cfargotunnel.com', 'proxied': True,
                            'comment': 'cloudpanel-site:' + OTHER}])
    store = FakeStore()  # OTHER does not exist; no row either
    report = make(api, store).reconcile({})
    assert report['cleaned'] == 1
    assert api.records == []


def test_reconcile_keeps_foreign_records():
    api = FakeApi(records=[{'id': 'manual', 'type': 'CNAME',
                            'name': 'manual.acmehost.example',
                            'content': 'elsewhere.example', 'proxied': True,
                            'comment': None}])
    report = make(api, FakeStore()).reconcile({})
    assert report['cleaned'] == 0 and len(api.records) == 1


def test_reconcile_marks_conflicting_record_as_failed():
    api = FakeApi(records=[{'id': 'manual', 'type': 'A',
                            'name': 'dns-test.acmehost.example',
                            'content': '203.0.113.9', 'proxied': False,
                            'comment': None}])
    store = FakeStore()
    store._rows[SITE] = {'site_id': SITE, 'hostname': 'dns-test.acmehost.example',
                        'record_id': 'x', 'target': 'tid.cfargotunnel.com',
                        'status': 'enabled', 'last_error': None}
    report = make(api, store).reconcile({})
    assert report['failed'] == 1
    assert store._rows[SITE]['status'] == 'failed'
    assert [r['id'] for r in api.records] == ['manual']


# -- static / secret contracts ---------------------------------------------

def test_sudoers_has_anchored_verbs_and_no_wildcard():
    assert '/usr/local/sbin/cloudpanel-site-dns ^create$' in SUDOERS
    assert '/usr/local/sbin/cloudpanel-site-dns ^delete$' in SUDOERS
    assert '/usr/local/sbin/cloudpanel-site-dns ^status$' in SUDOERS
    assert '/usr/local/sbin/cloudpanel-site-dns ^reconcile$' in SUDOERS
    assert 'cloudpanel-site-dns *' not in SUDOERS


def test_systemd_timer_and_service_are_present_and_inert_input():
    service = (UNITS / 'cloudpanel-site-dns-reconcile.service').read_text()
    timer = (UNITS / 'cloudpanel-site-dns-reconcile.timer').read_text()
    assert 'ExecStart=/usr/local/sbin/cloudpanel-site-dns reconcile' in service
    assert 'StandardInput=null' in service
    assert 'OnCalendar=*:0/15' in timer


def test_helper_never_uses_a_shell():
    source = HELPER.read_text()
    assert 'shell=True' not in source
    assert 'os.system' not in source
    assert 'os.popen' not in source


def test_helper_result_contains_no_token_or_authorization():
    result = make().create({'site_id': SITE})
    blob = json.dumps(result).lower()
    assert 'token' not in blob and 'authorization' not in blob
    assert 'bearer' not in blob


def test_docs_cover_opt_in_rollback_and_limits():
    for phrase in ('site DNS', 'opt-in', 'rollback', 'Universal SSL',
                   'single-level'):
        assert phrase.lower() in DOCS.lower()
