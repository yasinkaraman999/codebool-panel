"""Contract tests for the Cloudflare tunnel tooling (offline, no network).

A fake HTTP transport stands in for api.cloudflare.com so verify/create/
ingress/DNS decisions, 403 handling and dry-run behaviour are asserted without
a VM, a token or a Cloudflare account. systemd/nginx artifacts are checked
statically because they are installed by root only on the VM.
"""
import importlib.util
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
CF = ROOT / 'ops' / 'cloudflare'
DOC = ROOT / 'docs' / 'cloudflare.md'
SCRIPT = (CF / 'tunnel-setup.sh').read_text()
UNIT = (CF / 'cloudflared.service').read_text()
VHOST = (CF / 'tunnel-origin.internal.conf').read_text()
DOCS = DOC.read_text()
SHA_ARM64 = ('b155cec3e48e489cfb8e5c602769fb8c771083018d8881d68b4d18a791567c5a')


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, str(CF))
cf_api = load_module('cf_api', CF / 'cf_api.py')
dns = load_module('dns_record', CF / 'dns-record.py')


def ok(result=None):
    return (200, {'success': True, 'result': result, 'errors': []})


def err(status=403, code=10000, message='Authentication error'):
    return (status, {'success': False, 'result': None,
                     'errors': [{'code': code, 'message': message}]})


class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        if not self.responses:
            raise AssertionError('unexpected call %s %s' % (method, path))
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def make_api(responses):
    transport = FakeTransport(responses)
    api = cf_api.CloudflareAPI('test-token', 'acc123', 'acmehost.example',
                               transport=transport)
    return api, transport


# -- syntax contracts -------------------------------------------------------

def test_bash_script_has_valid_syntax():
    result = subprocess.run(['bash', '-n', str(CF / 'tunnel-setup.sh')],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_python_scripts_compile():
    for name in ('cf_api.py', 'dns-record.py'):
        source = (CF / name).read_text()
        compile(source, name, 'exec')


# -- token verify -----------------------------------------------------------

def test_verify_token_uses_account_endpoint():
    api, transport = make_api([ok({'status': 'active'})])
    assert api.verify_token() == (True, 'ok')
    assert transport.calls[0][1] == '/accounts/acc123/tokens/verify'


def test_verify_token_403_is_a_warning_not_a_crash():
    api, _ = make_api([err(403, 10000, 'Invalid API Token')])
    verified, message = api.verify_token()
    assert verified is False
    assert '10000' in message


# -- tunnel create / reuse / probe -----------------------------------------

def test_ensure_tunnel_reuses_exact_name_without_writes():
    api, transport = make_api([ok([{'id': 'tid', 'name': cf_api.TUNNEL_NAME}])])
    tunnel, created = api.ensure_tunnel()
    assert created is False
    assert tunnel['id'] == 'tid'
    assert [call[0] for call in transport.calls] == ['GET']


def test_find_tunnel_ignores_deleted_records():
    api, _ = make_api([ok([
        {'id': 'old', 'name': cf_api.TUNNEL_NAME, 'deleted_at': 'yes'},
        {'id': 'tid', 'name': cf_api.TUNNEL_NAME},
    ])])
    assert api.find_tunnel()['id'] == 'tid'


def test_ensure_tunnel_probes_then_creates_with_config_src():
    responses = [
        ok([]),
        ok({'id': 'probe-id', 'name': 'probe'}),
        ok({'id': 'probe-id'}),
        ok({'id': 'tid', 'name': cf_api.TUNNEL_NAME}),
    ]
    api, transport = make_api(responses)
    tunnel, created = api.ensure_tunnel()
    assert created is True and tunnel['id'] == 'tid'
    assert transport.calls[1][2]['name'].startswith(cf_api.PROBE_PREFIX)
    assert transport.calls[2][0] == 'DELETE'
    assert 'probe-id' in transport.calls[2][1]
    assert transport.calls[3][2] == {'name': cf_api.TUNNEL_NAME,
                                     'config_src': 'cloudflare'}


def test_dry_run_ensure_tunnel_returns_none_without_post():
    api, transport = make_api([ok([])])
    tunnel, created = api.ensure_tunnel(dry_run=True)
    assert tunnel is None and created is False
    assert [call[0] for call in transport.calls] == ['GET']


def test_probe_403_is_actionable_and_mentions_zero_trust():
    api, _ = make_api([err()])
    with pytest.raises(cf_api.TunnelPermissionError) as caught:
        api.probe_create_permission()
    text = str(caught.value)
    assert 'Cloudflare Tunnel → Edit' in text
    assert 'Zero Trust' in text
    assert '403' in text


def test_probe_delete_404_is_treated_as_already_gone():
    api, _ = make_api([ok({'id': 'probe-id'}), err(404, 1001, 'not found')])
    probe = api.probe_create_permission()
    assert probe['id'] == 'probe-id'


def test_probe_delete_failure_reports_leftover_tunnel():
    api, _ = make_api([ok({'id': 'probe-id'}), err(403, 1001, 'Not authorized')])
    with pytest.raises(cf_api.CloudflareError) as caught:
        api.probe_create_permission()
    assert 'probe-id' in str(caught.value)


# -- ingress ----------------------------------------------------------------

def test_apply_ingress_puts_exact_origin_policy():
    api, transport = make_api([ok({'config': {'ingress': []}}), ok({})])
    assert api.apply_ingress('tid') == 'updated'
    method, path, body = transport.calls[-1]
    assert method == 'PUT'
    assert path == '/accounts/acc123/cfd_tunnel/tid/configurations'
    ingress = body['config']['ingress']
    assert ingress[0]['hostname'] == '*.acmehost.example'
    assert ingress[0]['service'] == 'https://127.0.0.1:443'
    assert ingress[0]['originRequest'] == {
        'noTLSVerify': True,
        'originServerName': 'tunnel-origin.internal',
        'connectTimeout': 10,
    }
    assert ingress[1] == {'service': 'http_status:404'}


def test_apply_ingress_is_idempotent_with_cloudflare_defaults():
    live = cf_api.desired_ingress('acmehost.example')
    live[0]['originRequest']['http2Origin'] = False
    api, transport = make_api([ok({'config': {'ingress': live}})])
    assert api.apply_ingress('tid') == 'unchanged'
    assert all(call[0] == 'GET' for call in transport.calls)


def test_apply_ingress_repairs_a_partial_config():
    api, transport = make_api([
        ok({'config': {'ingress': [{'service': 'http_status:404'}]}}),
        ok({}),
    ])
    assert api.apply_ingress('tid') == 'updated'
    assert transport.calls[-1][0] == 'PUT'


def test_apply_ingress_dry_run_does_not_put():
    api, transport = make_api([ok({'config': {'ingress': []}})])
    assert api.apply_ingress('tid', dry_run=True) == 'would-update'
    assert [call[0] for call in transport.calls] == ['GET']


def test_status_reports_tunnel_ingress_and_error():
    ingress = cf_api.desired_ingress('acmehost.example')
    api, _ = make_api([
        ok([{'id': 'tid', 'name': cf_api.TUNNEL_NAME, 'created_at': 'now'}]),
        ok({'config': {'ingress': ingress}}),
    ])
    info = api.status()
    assert info['tunnel']['id'] == 'tid'
    assert info['ingress'][0]['hostname'] == '*.acmehost.example'
    assert info['error'] is None


# -- connector token --------------------------------------------------------

def test_tunnel_token_file_is_0600_and_idempotent(tmp_path):
    path = tmp_path / 'cloudflared.env'
    api, transport = make_api([ok('tunnel-secret'), ok('tunnel-secret')])
    assert api.install_tunnel_token('tid', str(path)) is True
    assert path.read_text() == 'TUNNEL_TOKEN=tunnel-secret\n'
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert api.install_tunnel_token('tid', str(path)) is False
    assert transport.calls[0][1].endswith('/cfd_tunnel/tid/token')


def test_tunnel_cname_target_requires_the_managed_tunnel():
    api, _ = make_api([ok([])])
    with pytest.raises(cf_api.CloudflareError) as caught:
        cf_api.tunnel_cname_target(api)
    assert 'tunnel-setup.sh --install' in str(caught.value)


# -- DNS policy -------------------------------------------------------------

@pytest.mark.parametrize('hostname', [
    'acmehost.example',
    '*.acmehost.example',
    'mail.acmehost.example',
    'webmail.acmehost.example',
    'autoconfig.acmehost.example',
    'autodiscover.acmehost.example',
    'MAIL.ACMEHOST.EXAMPLE',
    '_dmarc.acmehost.example',
    'other.example.com',
    'demo',
])
def test_dns_policy_refuses_apex_wildcard_protected_and_outside(hostname):
    with pytest.raises(cf_api.DnsPolicyError):
        cf_api.validate_hostname(hostname, 'acmehost.example')


def test_dns_policy_refuses_mx_targets():
    targets = {'mailcow.acmehost.example.'}
    with pytest.raises(cf_api.DnsPolicyError):
        cf_api.validate_hostname('mailcow.acmehost.example', 'acmehost.example',
                                 targets)


def test_dns_policy_accepts_normal_site_names():
    assert cf_api.validate_hostname('App.Acmehost.example.',
                                    'acmehost.example') == 'app.acmehost.example'
    assert cf_api.validate_hostname('clp-test.acmehost.example',
                                    'acmehost.example') == 'clp-test.acmehost.example'


def test_decide_record_creates_when_absent():
    assert cf_api.decide_record([], 'app.acmehost.example',
                                'tid.cfargotunnel.com') == ('create', None)


def test_decide_record_is_idempotent_for_the_managed_cname():
    existing = [{'id': 'r1', 'type': 'CNAME', 'name': 'app.acmehost.example',
                 'content': 'tid.cfargotunnel.com', 'proxied': True}]
    action, record = cf_api.decide_record(existing, 'app.acmehost.example',
                                          'tid.cfargotunnel.com')
    assert action == 'unchanged' and record['id'] == 'r1'


def test_decide_record_refuses_a_records_and_foreign_cnames():
    with pytest.raises(cf_api.RecordConflictError):
        cf_api.decide_record([{'id': 'r1', 'type': 'A',
                               'name': 'app.acmehost.example',
                               'content': '192.0.43.9'}],
                             'app.acmehost.example', 'tid.cfargotunnel.com')
    with pytest.raises(cf_api.RecordConflictError):
        cf_api.decide_record([{'id': 'r2', 'type': 'CNAME',
                               'name': 'app.acmehost.example',
                               'content': 'other.example.com',
                               'proxied': True}],
                             'app.acmehost.example', 'tid.cfargotunnel.com')
    with pytest.raises(cf_api.RecordConflictError):
        cf_api.decide_record([{'id': 'r3', 'type': 'CNAME',
                               'name': 'app.acmehost.example',
                               'content': 'tid.cfargotunnel.com',
                               'proxied': False}],
                             'app.acmehost.example', 'tid.cfargotunnel.com')


# -- DNS create / delete flows ---------------------------------------------

def test_dns_create_plan_dry_run_sends_no_writes():
    api, transport = make_api([
        ok([{'id': 'tid', 'name': cf_api.TUNNEL_NAME}]),
        ok([]),
    ])
    plan = dns.create_plan(api, 'zone1', 'app.acmehost.example',
                           'acmehost.example', set())
    assert plan['action'] == 'create'
    assert dns.execute_create(api, 'zone1', plan, dry_run=True) == 'create'
    assert [call[0] for call in transport.calls] == ['GET', 'GET']


def test_dns_create_posts_proxied_cname_only_once():
    api, transport = make_api([
        ok([{'id': 'tid', 'name': cf_api.TUNNEL_NAME}]),
        ok([]),
        ok({'id': 'r1'}),
    ])
    plan = dns.create_plan(api, 'zone1', 'app.acmehost.example',
                           'acmehost.example', set())
    assert dns.execute_create(api, 'zone1', plan) == 'created'
    method, path, body = transport.calls[-1]
    assert method == 'POST' and path == '/zones/zone1/dns_records'
    assert body == {'type': 'CNAME', 'name': 'app.acmehost.example',
                    'content': 'tid.cfargotunnel.com', 'proxied': True,
                    'ttl': 1}


def test_dns_create_is_idempotent_with_existing_record():
    existing = [{'id': 'r1', 'type': 'CNAME', 'name': 'app.acmehost.example',
                 'content': 'tid.cfargotunnel.com', 'proxied': True}]
    api, transport = make_api([
        ok([{'id': 'tid', 'name': cf_api.TUNNEL_NAME}]),
        ok(existing),
    ])
    plan = dns.create_plan(api, 'zone1', 'app.acmehost.example',
                           'acmehost.example', set())
    assert plan['action'] == 'unchanged'
    assert dns.execute_create(api, 'zone1', plan) == 'unchanged'
    assert all(call[0] == 'GET' for call in transport.calls)


def test_dns_delete_refuses_protected_names_before_api():
    api, transport = make_api([])
    with pytest.raises(cf_api.DnsPolicyError):
        dns.delete_plan(api, 'zone1', 'mail.acmehost.example',
                        'acmehost.example', set())
    assert transport.calls == []


def test_dns_delete_absent_record_is_a_noop():
    api, transport = make_api([
        ok([{'id': 'tid', 'name': cf_api.TUNNEL_NAME}]),
        ok([]),
    ])
    plan = dns.delete_plan(api, 'zone1', 'app.acmehost.example',
                           'acmehost.example', set())
    assert plan['action'] == 'absent'
    assert dns.execute_delete(api, 'zone1', plan) == 'absent'
    assert all(call[0] == 'GET' for call in transport.calls)


def test_dns_delete_dry_run_sends_no_writes():
    existing = [{'id': 'r1', 'type': 'CNAME', 'name': 'app.acmehost.example',
                 'content': 'tid.cfargotunnel.com', 'proxied': True}]
    api, transport = make_api([
        ok([{'id': 'tid', 'name': cf_api.TUNNEL_NAME}]),
        ok(existing),
    ])
    plan = dns.delete_plan(api, 'zone1', 'app.acmehost.example',
                           'acmehost.example', set())
    assert plan['action'] == 'delete'
    assert dns.execute_delete(api, 'zone1', plan, dry_run=True) == 'delete'
    assert all(call[0] == 'GET' for call in transport.calls)


def test_dns_delete_refuses_foreign_records():
    existing = [{'id': 'r1', 'type': 'A', 'name': 'app.acmehost.example',
                 'content': '192.0.43.9'}]
    api, _ = make_api([
        ok([{'id': 'tid', 'name': cf_api.TUNNEL_NAME}]),
        ok(existing),
    ])
    with pytest.raises(cf_api.RecordConflictError):
        dns.delete_plan(api, 'zone1', 'app.acmehost.example',
                        'acmehost.example', set())


# -- static artifacts -------------------------------------------------------

def test_systemd_unit_is_hardened_and_token_free():
    assert 'ExecStart=/usr/local/bin/cloudflared --no-autoupdate tunnel run' in UNIT
    assert '--token' not in UNIT
    assert 'EnvironmentFile=/etc/cloudpanel-control/cloudflared.env' in UNIT
    assert 'DynamicUser=yes' in UNIT
    for fragment in (
        'NoNewPrivileges=yes',
        'CapabilityBoundingSet=',
        'ProtectSystem=strict',
        'ProtectHome=yes',
        'PrivateTmp=yes',
        'PrivateDevices=yes',
        'ProtectKernelTunables=yes',
        'ProtectKernelModules=yes',
        'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX',
        'Restart=always',
        'WantedBy=multi-user.target',
    ):
        assert fragment in UNIT


def test_origin_vhost_is_not_default_and_closes_unmatched():
    assert 'listen 443 ssl;' in VHOST
    assert 'default_server' not in VHOST
    assert 'ssl_reject_handshake on;' not in VHOST
    assert 'server_name tunnel-origin.internal;' in VHOST
    assert 'return 444;' in VHOST
    assert '/etc/nginx/ssl/tunnel-origin.internal.crt' in VHOST
    assert '/etc/nginx/ssl/tunnel-origin.internal.key' in VHOST


def test_tunnel_script_pins_cloudflared_and_guards_writes():
    for fragment in (
        "CF_VERSION='2026.11.1'",
        SHA_ARM64,
        'sha256sum -c',
        "TUNNEL_NAME='cloudpanel-acmehost'",
        '/etc/cloudpanel-control/cloudflared.env',
        '0600',
        '--dry-run',
        '--install',
        '--remove',
        '--status',
    ):
        assert fragment in SCRIPT
    assert '--token' not in SCRIPT
    assert 'cloudpanel-permprobe-' in (CF / 'cf_api.py').read_text()


def test_dry_run_function_calls_no_mutating_helpers():
    body = SCRIPT[SCRIPT.index('run_dry_run() {'):SCRIPT.index('run_install() {')]
    for forbidden in ('install_cloudflared', 'ensure_origin_cert',
                      'install_vhost', 'install_unit', 'install-token'):
        assert forbidden not in body


def test_docs_cover_scopes_1033_and_runbook():
    for fragment in ('Zone → DNS', 'Account → Cloudflare Tunnel', 'Edit',
                     'Zero Trust', '1033', '502', '521', '--confirm',
                     'wildcard', 'sha256', '--dry-run', '--remove'):
        assert fragment in DOCS


def test_docs_and_scripts_share_the_pinned_checksum():
    assert SHA_ARM64 in DOCS


def test_repo_has_no_cloudflare_credentials():
    pattern = re.compile(r'CLOUDFLARE_API_TOKEN\s*=\s*[A-Za-z0-9_-]{20,}')
    for path in list(CF.glob('*')) + [DOC]:
        if path.is_file():
            assert not pattern.search(path.read_text(errors='ignore')), path


def test_parse_env_does_not_execute_or_expand():
    values = cf_api.parse_env(
        '# comment\nCLOUDFLARE_API_TOKEN="abc"\n'
        'CLOUDFLARE_ZONE_NAME=acmehost.example\n'
        'IGNORED_LINE\n')
    assert values == {'CLOUDFLARE_API_TOKEN': 'abc',
                      'CLOUDFLARE_ZONE_NAME': 'acmehost.example'}
