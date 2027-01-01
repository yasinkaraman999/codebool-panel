"""Offline contract tests for the root-owned per-domain TLS helper.

A temporary nginx/openssl/acme surface stands in for the VM, so certificate
parsing, expiry maths, marker idempotency, rollback and ACME refusal are proven
without root. Static rules in the same module are covered by test_ssl_static.
"""
import importlib.util
import json
import os
import stat
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[3]
OPS = ROOT / 'ops'
sys.path.insert(0, str(OPS))


def load_helper():
    loader = SourceFileLoader('cloudpanel_domain_ssl', str(OPS / 'cloudpanel-domain-ssl'))
    spec = importlib.util.spec_from_loader('cloudpanel_domain_ssl', loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules['cloudpanel_domain_ssl'] = module
    spec.loader.exec_module(module)
    return module


ssl = load_helper()
# Never run the real host-hardening binary from a test (a panel host has it).
ssl.HARDENING = '/nonexistent/cloudpanel-host-hardening'
DOMAIN = 'php.demo.test'
ALIAS = 'shop.demo.test'


def script(path, body):
    path.write_text('#!/bin/sh\n' + body + '\n')
    path.chmod(0o755)
    return str(path)


@pytest.fixture
def layout(tmp_path):
    sites = tmp_path / 'sites'
    ssl_dir = tmp_path / 'ssl'
    work = tmp_path / 'run'
    backup = tmp_path / 'backup'
    for directory in (sites, ssl_dir, work, backup):
        directory.mkdir()
    return ssl.Layout(
        sites_enabled=sites, ssl_directory=ssl_dir,
        ca_directory=tmp_path / 'ca', backup_root=backup,
        lock_path=work / 'ssl.lock', audit_log=tmp_path / 'audit.log',
        work_root=work, renew_directory=tmp_path / 'renew', nginx=script(tmp_path / 'nginx', 'exit 0'),
        systemctl=script(tmp_path / 'systemctl', 'exit 0'),
        openssl='/opt/homebrew/bin/openssl' if Path('/opt/homebrew/bin/openssl').exists()
        else '/usr/bin/openssl',
        # Never the host's real clpctl; tests that need one set a script.
        clpctl=str(tmp_path / 'no-clpctl'),
        acme=str(tmp_path / 'acme.sh'), cf_env=tmp_path / 'cloudflare.env',
        server_ips=('10.0.0.9',), resolver=lambda host: [
            {'ip': '10.0.0.9', 'canonical': host}],
        verify_http=False, require_root=False)


def make_ca(layout, days=3650):
    layout.ca_directory.mkdir()
    ca_key = layout.ca_directory / 'ca.key'
    ca_crt = layout.ca_directory / 'ca.crt'
    subprocess.run([layout.openssl, 'genpkey', '-algorithm', 'RSA',
                    '-pkeyopt', 'rsa_keygen_bits:2048', '-out', str(ca_key)],
                   check=True, capture_output=True)
    subprocess.run([layout.openssl, 'req', '-x509', '-new', '-key', str(ca_key),
                    '-subj', '/CN=CloudPanel VM local test CA', '-days', str(days),
                    '-out', str(ca_crt)], check=True, capture_output=True)
    os.chmod(ca_key, 0o600)
    return ca_crt, ca_key


def make_vhost(layout, domain=DOMAIN, extra=''):
    body = (
        'server {\n'
        '  listen 80;\n'
        '  listen 443 ssl;\n'
        '  ssl_certificate ' + str(layout.ssl_directory / (domain + '.crt')) + ';\n'
        '  ssl_certificate_key ' + str(layout.ssl_directory / (domain + '.key')) + ';\n'
        '  server_name ' + domain + ';\n'
        '  location / { return 200 "ok"; }\n'
        + extra + '}\n')
    path = Path(layout.sites_enabled) / (domain + '.conf')
    path.write_text(body)
    return path


def issue_site(layout, include_aliases=False, aliases=(), domain=DOMAIN):
    make_ca(layout)
    make_vhost(layout, domain)
    return ssl.execute({'action': 'reissue', 'domain': domain,
                        'include_aliases': include_aliases,
                        'aliases': list(aliases)}, layout)


# --- certificate text parsing -------------------------------------------------

CERT_TEXT = (
    'subject=CN = php.demo.test\n'
    'issuer=CN = CloudPanel VM local test CA\n'
    'notBefore=Nov 20 21:24:34 2026 GMT\n'
    'notAfter=Feb 18 21:24:34 2027 GMT\n'
    'X509v3 Subject Alternative Name: \n'
    '    DNS:php.demo.test, DNS:shop.demo.test\n')


def test_parse_cert_dates_reads_both_bounds():
    before, after = ssl.parse_cert_dates(CERT_TEXT)
    assert before == datetime(2026, 11, 20, 21, 24, 34, tzinfo=UTC)
    assert after == datetime(2027, 2, 18, 21, 24, 34, tzinfo=UTC)


def test_parse_cert_dates_tolerates_single_digit_day_and_unknown_lines():
    before, _after = ssl.parse_cert_dates(
        'subject=CN=x\nnotBefore=Nov  6 12:00:00 2036 GMT\n')
    assert before == datetime(2036, 11, 6, 12, 0, 0, tzinfo=UTC)


def test_parse_cert_dates_returns_none_for_garbage():
    assert ssl.parse_cert_dates('nothing here') == (None, None)


def test_subject_and_issuer_parse():
    fields = dict(ssl.parse_cert_subject(CERT_TEXT))
    assert fields['subject'] == 'CN = php.demo.test'
    assert fields['issuer'] == 'CN = CloudPanel VM local test CA'


@pytest.mark.parametrize('days,expected', [(30, 30), (14, 14), (0, 0), (-3, -3)])
def test_days_left_uses_whole_days(days, expected):
    now = datetime(2027, 1, 1, tzinfo=UTC)
    assert ssl.days_left(now + timedelta(days=days), now) == expected


def test_days_left_accepts_naive_datetimes():
    now = datetime(2027, 1, 1, tzinfo=UTC)
    assert ssl.days_left(datetime(2027, 1, 11, tzinfo=UTC), now.replace(tzinfo=None)) == 10


def test_days_left_none_for_non_datetime():
    assert ssl.days_left('2027-01-01') is None


@pytest.mark.parametrize('issuer,source', [
    ('CN = CloudPanel VM local test CA', 'local-ca'),
    ("C = US, O = Let's Encrypt, CN = R11", 'letsencrypt'),
    ('CN = Some Corporate CA', 'imported'),
])
def test_classify_source(issuer, source):
    assert ssl.classify_source(issuer) == source


# --- HSTS ---------------------------------------------------------------------

def base_vhost():
    return ('server {\n  listen 80;\n  listen 443 ssl;\n'
            '  ssl_certificate /etc/nginx/ssl-certificates/php.demo.test.crt;\n'
            '  server_name php.demo.test;\n}\n')


def test_validate_hsts_disabled_canonicalises():
    assert ssl.validate_hsts(False, 999, True, True) == {
        'enabled': False, 'max_age': 0, 'include_subdomains': False, 'preload': False}


def test_validate_hsts_rejects_preload_without_one_year():
    with pytest.raises(ssl.SslError) as error:
        ssl.validate_hsts(True, 3600, True, True)
    assert error.value.code == 'invalid_preload'


def test_validate_hsts_rejects_out_of_range_age():
    with pytest.raises(ssl.SslError) as error:
        ssl.validate_hsts(True, 99999999, False, False)
    assert error.value.code == 'invalid_max_age'


def test_apply_hsts_inserts_managed_header_only_in_tls_block():
    updated = ssl.apply_hsts(base_vhost(), DOMAIN,
                             ssl.validate_hsts(True, 31536000, True, False))
    assert updated.count(ssl.HSTS_BEGIN) == 1
    assert 'max-age=31536000; includeSubDomains' in updated
    # The marker is inside the TLS server block, before its closing brace.
    assert updated.startswith('server {\n' + ssl.HSTS_BEGIN)
    assert updated.index(ssl.HSTS_END) < updated.index('server_name')


def test_apply_hsts_is_idempotent():
    params = ssl.validate_hsts(True, 31536000, True, True)
    once = ssl.apply_hsts(base_vhost(), DOMAIN, params)
    twice = ssl.apply_hsts(once, DOMAIN, params)
    assert once == twice
    assert twice.count(ssl.HSTS_BEGIN) == 1


def test_apply_hsts_updates_parameters_in_place():
    once = ssl.apply_hsts(base_vhost(), DOMAIN,
                          ssl.validate_hsts(True, 31536000, True, False))
    twice = ssl.apply_hsts(once, DOMAIN,
                           ssl.validate_hsts(True, 63072000, False, False))
    assert twice.count(ssl.HSTS_BEGIN) == 1
    assert 'max-age=63072000' in twice
    assert 'includeSubDomains' not in twice


def test_apply_hsts_remove_strips_only_the_marker():
    once = ssl.apply_hsts(base_vhost(), DOMAIN,
                          ssl.validate_hsts(True, 31536000, True, False))
    removed = ssl.apply_hsts(once, DOMAIN, ssl.validate_hsts(False, 0, False, False))
    assert ssl.HSTS_BEGIN not in removed
    assert removed == base_vhost()


def test_apply_hsts_refuses_unmanaged_header():
    text = base_vhost().replace(
        '  server_name php.demo.test;',
        '  server_name php.demo.test;\n  add_header Strict-Transport-Security "max-age=1";')
    with pytest.raises(ssl.SslError) as error:
        ssl.apply_hsts(text, DOMAIN, ssl.validate_hsts(True, 31536000, True, False))
    assert error.value.code == 'hsts_unmanaged'


def test_apply_hsts_requires_a_tls_vhost():
    with pytest.raises(ssl.SslError) as error:
        ssl.apply_hsts(base_vhost(), 'other.demo.test',
                       ssl.validate_hsts(True, 31536000, True, False))
    assert error.value.code == 'no_tls_vhost'


# --- force HTTPS --------------------------------------------------------------

def test_apply_force_inserts_one_marker_and_is_idempotent():
    once = ssl.apply_force_https(base_vhost(), DOMAIN, True)
    twice = ssl.apply_force_https(once, DOMAIN, True)
    assert once == twice
    assert twice.count(ssl.FORCE_BEGIN) == 1
    assert 'return 301 https://$host$request_uri;' in twice


def test_apply_force_disable_restores_vhost():
    once = ssl.apply_force_https(base_vhost(), DOMAIN, True)
    assert ssl.apply_force_https(once, DOMAIN, False) == base_vhost()


def test_apply_force_targets_the_http_block_of_a_split_vhost():
    text = ('server {\n  listen 80;\n  server_name php.demo.test;\n  return 200;\n}\n'
            'server {\n  listen 443 ssl;\n  ssl_certificate /x.crt;\n'
            '  server_name php.demo.test;\n}\n')
    updated = ssl.apply_force_https(text, DOMAIN, True)
    http_block, https_block = updated.split('server {\n  listen 443 ssl;')
    assert ssl.FORCE_BEGIN in http_block
    assert ssl.FORCE_BEGIN not in https_block
    hsts, force = ssl.vhost_summary(updated, DOMAIN)
    assert force['enabled'] is True


def test_apply_force_skips_existing_unmanaged_redirect():
    text = base_vhost().replace(
        '  server_name php.demo.test;',
        '  server_name php.demo.test;\n'
        '  if ($scheme != "https") { return 301 https://$host$request_uri; }')
    with pytest.raises(ssl.SslError) as error:
        ssl.apply_force_https(text, DOMAIN, True)
    assert error.value.code == 'force_https_unmanaged'


def test_vhost_summary_reports_both_controls():
    text = ssl.apply_force_https(
        ssl.apply_hsts(base_vhost(), DOMAIN,
                       ssl.validate_hsts(True, 31536000, True, False)),
        DOMAIN, True)
    hsts, force = ssl.vhost_summary(text, DOMAIN)
    assert hsts['enabled'] and hsts['max_age'] == 31536000
    assert hsts['vhosts'] == 1 and not hsts['unmanaged']
    assert force['enabled'] and not force['unmanaged']


# --- status -------------------------------------------------------------------

def test_status_reports_missing_certificate(layout):
    make_vhost(layout)
    payload = ssl.execute({'action': 'status', 'domain': DOMAIN}, layout)
    assert payload['status'] == 'ok'
    assert payload['available'] is False and payload['reason'] == 'cert_missing'


def test_status_parses_issued_leaf_and_sans(layout):
    issue_site(layout)
    payload = ssl.execute({'action': 'status', 'domain': DOMAIN}, layout)
    assert payload['available'] is True
    assert payload['source'] == 'local-ca'
    assert payload['sans'] == [DOMAIN]
    assert payload['chain_valid'] is True
    assert payload['key_matches'] is True
    assert payload['key_mode'] == '0600'
    assert payload['days_left'] >= 80
    assert payload['vhosts'][0]['server_names'] == [DOMAIN]


def test_status_never_returns_key_material(layout):
    issue_site(layout)
    payload = ssl.execute({'action': 'status', 'domain': DOMAIN}, layout)
    assert 'PRIVATE KEY' not in json.dumps(payload)
    assert 'private.key' not in json.dumps(payload).replace(
        str(layout.ssl_directory), '')


def test_status_reports_hsts_and_force(layout):
    issue_site(layout)
    ssl.execute({'action': 'hsts', 'domain': DOMAIN, 'enabled': True,
                 'max_age': 31536000, 'include_subdomains': True,
                 'preload': False}, layout)
    ssl.execute({'action': 'force-https', 'domain': DOMAIN, 'enabled': True}, layout)
    payload = ssl.execute({'action': 'status', 'domain': DOMAIN}, layout)
    assert payload['hsts']['enabled'] is True
    assert payload['hsts']['max_age'] == 31536000
    assert payload['force_https']['enabled'] is True


# --- reissue ------------------------------------------------------------------

def test_reissue_issues_local_ca_leaf_and_includes_aliases(layout):
    payload = issue_site(layout, include_aliases=True, aliases=[ALIAS])
    assert payload['reissued'] is True
    assert payload['sans'] == [DOMAIN, ALIAS]
    status = ssl.execute({'action': 'status', 'domain': DOMAIN}, layout)
    assert status['sans'] == [DOMAIN, ALIAS]
    assert status['not_after']


def test_reissue_is_idempotent_for_sans(layout):
    issue_site(layout, include_aliases=True, aliases=[ALIAS])
    again = ssl.execute({'action': 'reissue', 'domain': DOMAIN,
                         'include_aliases': True, 'aliases': [ALIAS]}, layout)
    assert again['sans'] == [DOMAIN, ALIAS]
    status = ssl.execute({'action': 'status', 'domain': DOMAIN}, layout)
    assert status['sans'] == [DOMAIN, ALIAS]


def test_reissue_refuses_public_certificate(layout):
    make_ca(layout)
    make_vhost(layout)
    cert = layout.ssl_directory / (DOMAIN + '.crt')
    key = layout.ssl_directory / (DOMAIN + '.key')
    subprocess.run([layout.openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', str(key), '-out', str(cert),
                    '-subj', '/CN=' + DOMAIN + "/O=Let's Encrypt",
                    '-addext', 'subjectAltName=DNS:' + DOMAIN,
                    '-days', '90'], check=True, capture_output=True)
    with pytest.raises(ssl.SslError) as error:
        ssl.execute({'action': 'reissue', 'domain': DOMAIN}, layout)
    assert error.value.code == 'use_letsencrypt'


def test_reissue_refuses_imported_certificate(layout):
    make_ca(layout)
    make_vhost(layout)
    cert = layout.ssl_directory / (DOMAIN + '.crt')
    key = layout.ssl_directory / (DOMAIN + '.key')
    subprocess.run([layout.openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', str(key), '-out', str(cert),
                    '-subj', '/CN=' + DOMAIN + '/O=External CA',
                    '-addext', 'subjectAltName=DNS:' + DOMAIN,
                    '-days', '90'], check=True, capture_output=True)
    with pytest.raises(ssl.SslError) as error:
        ssl.execute({'action': 'reissue', 'domain': DOMAIN}, layout)
    assert error.value.code == 'imported_certificate'


def test_reissue_rolls_back_when_nginx_rejects(layout):
    make_ca(layout)
    make_vhost(layout)
    layout.nginx = script(Path(layout.work_root).parent / 'nginx-fail', 'exit 1')
    with pytest.raises(ssl.SslError) as error:
        ssl.execute({'action': 'reissue', 'domain': DOMAIN}, layout)
    assert error.value.code == 'nginx_test_failed'
    assert error.value.rolled_back is True
    assert not (layout.ssl_directory / (DOMAIN + '.crt')).exists()


def test_hsts_rollback_restores_vhost_bytes(layout):
    issue_site(layout)
    vhost = Path(layout.sites_enabled) / (DOMAIN + '.conf')
    original = vhost.read_bytes()
    layout.nginx = script(Path(layout.work_root).parent / 'nginx-fail', 'exit 1')
    with pytest.raises(ssl.SslError) as error:
        ssl.execute({'action': 'hsts', 'domain': DOMAIN, 'enabled': True,
                     'max_age': 31536000, 'include_subdomains': True}, layout)
    assert error.value.code == 'nginx_test_failed'
    assert error.value.rolled_back is True
    assert vhost.read_bytes() == original


def test_force_https_verification_failure_rolls_back(layout):
    issue_site(layout)
    vhost = Path(layout.sites_enabled) / (DOMAIN + '.conf')
    original = vhost.read_bytes()
    layout.verify_http = True
    layout.curl = script(Path(layout.work_root).parent / 'curl', 'echo "200 "')
    with pytest.raises(ssl.SslError) as error:
        ssl.execute({'action': 'force-https', 'domain': DOMAIN, 'enabled': True},
                    layout)
    assert error.value.code == 'redirect_verify_failed'
    assert error.value.rolled_back is True
    assert vhost.read_bytes() == original


def test_force_https_verification_pass_is_reported(layout):
    issue_site(layout)
    layout.verify_http = True
    layout.curl = script(Path(layout.work_root).parent / 'curl',
                         'case "$*" in *--resolve*) echo "200 ";; '
                         '*) echo "301 https://php.demo.test/";; esac')
    payload = ssl.execute({'action': 'force-https', 'domain': DOMAIN, 'enabled': True},
                          layout)
    assert payload['verification']['checked'] is True
    assert payload['verification']['http_status'] == 301


# --- Let's Encrypt eligibility ------------------------------------------------

def test_letsencrypt_refuses_private_name(layout):
    make_ca(layout)
    make_vhost(layout)
    with pytest.raises(ssl.SslError) as error:
        ssl.execute({'action': 'letsencrypt', 'domain': DOMAIN,
                     'email': 'ops@example.com'}, layout)
    assert error.value.code == 'private_name'


def test_letsencrypt_refuses_missing_dns(layout):
    layout.resolver = lambda host: (_ for _ in ()).throw(OSError('nx'))
    result = ssl.dns_eligibility(layout, 'shop.example.com')
    assert result['eligible'] is False and result['reason'] == 'dns_missing'


def test_letsencrypt_refuses_foreign_dns(layout):
    layout.server_ips = ('10.0.0.9',)
    layout.resolver = lambda host: [{'ip': '203.0.113.5', 'canonical': host}]
    result = ssl.dns_eligibility(layout, 'shop.example.com')
    assert result['reason'] == 'dns_elsewhere'


def test_letsencrypt_accepts_tunnel_cname(layout):
    layout.resolver = lambda host: [
        {'ip': '104.16.0.1', 'canonical': 'abc.cfargotunnel.com'}]
    result = ssl.dns_eligibility(layout, 'shop.example.com')
    assert result['eligible'] is True and result['reason'] == 'tunnel'


def test_letsencrypt_accepts_proxied_tunnel_with_dig(layout, monkeypatch):
    monkeypatch.setattr(ssl, '_resolver_default',
                        lambda host: [{'ip': '104.16.0.1', 'canonical': None}])
    layout.resolver = None
    layout.dig = script(Path(layout.work_root).parent / 'dig',
                        'echo abc.cfargotunnel.com.')
    result = ssl.dns_eligibility(layout, 'shop.example.com')
    assert result['eligible'] is True and result['reason'] == 'tunnel'


def test_letsencrypt_requires_the_acme_client(layout):
    layout.resolver = lambda host: [{'ip': '10.0.0.9', 'canonical': host}]
    make_ca(layout)
    make_vhost(layout)
    with pytest.raises(ssl.SslError) as error:
        ssl.execute({'action': 'letsencrypt', 'domain': 'shop.example.com',
                     'email': 'ops@example.com'}, layout)
    assert error.value.code == 'acme_unavailable'


def _acme_env(layout):
    layout.cf_env.write_text('CF_Token=fake-token\n')
    os.chmod(layout.cf_env, 0o600)


def test_letsencrypt_failure_keeps_the_current_certificate(layout):
    public = 'shop.example.com'
    issue_site(layout, domain=public)
    _acme_env(layout)
    layout.acme = script(Path(layout.work_root).parent / 'acme-fail', 'exit 1')
    cert = layout.ssl_directory / (public + '.crt')
    before = cert.read_bytes()
    with pytest.raises(ssl.SslError) as error:
        ssl.execute({'action': 'letsencrypt', 'domain': public,
                     'email': 'ops@example.com'}, layout)
    assert error.value.code == 'letsencrypt_failed'
    assert cert.read_bytes() == before


def test_letsencrypt_success_installs_public_leaf(layout):
    public = 'shop.example.com'
    issue_site(layout, domain=public)
    _acme_env(layout)
    work = Path(layout.work_root).parent
    source_key = work / 'le.key'
    source_cert = work / 'le.crt'
    subprocess.run([layout.openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', str(source_key), '-out', str(source_cert),
                    '-subj', '/CN=' + public + "/O=Let's Encrypt",
                    '-addext', 'subjectAltName=DNS:' + public,
                    '-days', '90'], check=True, capture_output=True)
    layout.acme = script(work / 'acme',
                         'case "$1" in --install-cert) '
                         'while [ $# -gt 0 ]; do '
                         'case "$1" in --key-file) shift; cp "' + str(source_key) + '" "$1";; '
                         '--fullchain-file) shift; cp "' + str(source_cert) + '" "$1";; '
                         'esac; shift; done;; esac; exit 0')
    payload = ssl.execute({'action': 'letsencrypt', 'domain': public,
                           'email': 'ops@example.com'}, layout)
    assert payload['source'] == 'letsencrypt'
    status = ssl.execute({'action': 'status', 'domain': public}, layout)
    assert status['source'] == 'letsencrypt'
    assert public in status['sans']


# --- per-domain DNS mode: HTTP-01 first, then DNS-01 via the zone's provider --

def _le_pair(layout, public):
    work = Path(layout.work_root).parent
    key, cert = work / ('le-%s.key' % public), work / ('le-%s.crt' % public)
    subprocess.run([layout.openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', str(key), '-out', str(cert),
                    '-subj', '/CN=' + public + "/O=Let's Encrypt",
                    '-addext', 'subjectAltName=DNS:' + public, '-days', '90'],
                   check=True, capture_output=True)
    return key, cert


def _recording_acme(layout, public, env_dump):
    key, cert = _le_pair(layout, public)
    return script(Path(layout.work_root).parent / 'acme-rec',
                  'echo "$@" >> "' + str(env_dump) + '"; env >> "' + str(env_dump) + '"; '
                  'case "$1" in --install-cert) '
                  'while [ $# -gt 0 ]; do '
                  'case "$1" in --key-file) shift; cp "' + str(key) + '" "$1";; '
                  '--fullchain-file) shift; cp "' + str(cert) + '" "$1";; '
                  'esac; shift; done;; esac; exit 0')


def test_cloudflare_mode_is_eligible_behind_the_proxy(layout):
    layout.resolver = lambda host: [{'ip': '104.21.58.93', 'canonical': host}]
    # orange cloud without a Cloudflare-managed zone: HTTP-01 is tried through the proxy
    assert ssl.dns_eligibility(layout, 'shop.example.com')['reason'] == 'cloudflare_proxy'
    result = ssl.dns_eligibility(layout, 'shop.example.com', 'cloudflare')
    assert result['eligible'] is True and result['reason'] == 'cloudflare'


def test_http01_success_skips_dns01(layout):
    public = 'shop.example.com'
    issue_site(layout, domain=public)
    key, cert = _le_pair(layout, public)
    layout.clpctl = script(Path(layout.work_root).parent / 'clpctl',
                           'cp "%s" "%s"; cp "%s" "%s"' % (
                               cert, layout.ssl_directory / (public + '.crt'),
                               key, layout.ssl_directory / (public + '.key')))
    layout.acme = script(Path(layout.work_root).parent / 'acme-never', 'exit 7')
    payload = ssl.execute({'action': 'letsencrypt', 'domain': public,
                           'email': 'ops@example.com', 'dns_mode': 'builtin'}, layout)
    assert payload['method'] == 'http-01' and payload['source'] == 'letsencrypt'


def test_http01_failure_falls_back_to_cloudflare_dns01(layout, tmp_path):
    public = 'shop.example.com'
    issue_site(layout, domain=public)
    layout.clpctl = script(Path(layout.work_root).parent / 'clpctl-fail', 'exit 1')
    layout.cfdns_dir = tmp_path / 'cfdns'
    layout.cfdns_dir.mkdir()
    (layout.cfdns_dir / 'zone1.env').write_text('CF_API_TOKEN=cf-secret\nCF_ACCOUNT_ID=acct1\n')
    os.chmod(layout.cfdns_dir / 'zone1.env', 0o600)
    dump = tmp_path / 'acme.log'
    layout.acme = _recording_acme(layout, public, dump)
    payload = ssl.execute({'action': 'letsencrypt', 'domain': public, 'email': 'ops@example.com',
                           'dns_mode': 'cloudflare', 'dns_credential': 'zone1'}, layout)
    assert payload['method'] == 'dns-01'
    log = dump.read_text()
    assert '--dns dns_cf' in log and 'CF_Token=cf-secret' in log and 'CF_Account_ID=acct1' in log
    assert 'cf-secret' not in json.dumps(payload)


def test_builtin_dns01_uses_powerdns(layout, tmp_path):
    public = 'shop.example.com'
    issue_site(layout, domain=public)
    layout.clpctl = str(tmp_path / 'missing-clpctl')
    layout.pdns_key = tmp_path / 'api.key'
    layout.pdns_key.write_text('a' * 64 + '\n')
    dump = tmp_path / 'acme.log'
    layout.acme = _recording_acme(layout, public, dump)
    payload = ssl.execute({'action': 'letsencrypt', 'domain': public, 'email': 'ops@example.com',
                           'dns_mode': 'builtin'}, layout)
    assert payload['method'] == 'dns-01'
    log = dump.read_text()
    assert '--dns dns_pdns' in log and 'PDNS_Token=' + 'a' * 64 in log
    assert 'PDNS_Url=http://127.0.0.1:8081' in log and 'PDNS_ServerId=localhost' in log


def test_external_mode_explains_when_http01_fails(layout, tmp_path):
    public = 'shop.example.com'
    issue_site(layout, domain=public)
    layout.clpctl = script(Path(layout.work_root).parent / 'clpctl-fail2', 'exit 1')
    layout.acme = script(Path(layout.work_root).parent / 'acme-any', 'exit 0')
    with pytest.raises(ssl.SslError) as error:
        ssl.execute({'action': 'letsencrypt', 'domain': public, 'email': 'ops@example.com',
                     'dns_mode': 'external'}, layout)
    assert error.value.code == 'letsencrypt_failed' and 'externally managed' in error.value.message


@pytest.mark.parametrize('extra', [{'dns_mode': 'weird'}, {'dns_credential': '../x'}])
def test_dns_fields_are_validated(layout, extra):
    with pytest.raises(ssl.SslError) as error:
        ssl.execute(dict({'action': 'status', 'domain': 'shop.example.com'}, **extra), layout)
    assert error.value.code == 'invalid_request'


def test_cloudflare_proxy_needs_every_address_in_cloudflare_ranges(layout):
    layout.server_ips = ('10.0.0.9',)
    layout.resolver = lambda host: [{'ip': '104.21.32.181', 'canonical': host},
                                    {'ip': '2606:4700:3036::ac43:9934', 'canonical': host}]
    assert ssl.dns_eligibility(layout, 'shop.example.com')['reason'] == 'cloudflare_proxy'
    layout.resolver = lambda host: [{'ip': '104.21.32.181', 'canonical': host},
                                    {'ip': '203.0.113.5', 'canonical': host}]
    assert ssl.dns_eligibility(layout, 'shop.example.com')['reason'] == 'dns_elsewhere'
    assert not ssl.is_cloudflare_ip('8.8.8.8') and ssl.is_cloudflare_ip('172.67.153.52')
    assert not ssl.is_cloudflare_ip('not-an-ip')


def test_cloudflare_proxy_issues_over_http01(layout):
    public = 'shop.example.com'
    issue_site(layout, domain=public)
    layout.resolver = lambda host: [{'ip': '172.67.153.52', 'canonical': host}]
    key, cert = _le_pair(layout, public)
    layout.clpctl = script(Path(layout.work_root).parent / 'clpctl-cf',
                           'cp "%s" "%s"; cp "%s" "%s"' % (
                               cert, layout.ssl_directory / (public + '.crt'),
                               key, layout.ssl_directory / (public + '.key')))
    layout.acme = script(Path(layout.work_root).parent / 'acme-never2', 'exit 7')
    payload = ssl.execute({'action': 'letsencrypt', 'domain': public,
                           'email': 'ops@example.com', 'dns_mode': 'builtin'}, layout)
    assert payload['method'] == 'http-01' and payload['source'] == 'letsencrypt'


def test_cloudflare_proxy_failure_is_explained_without_dns01(layout, tmp_path):
    public = 'shop.example.com'
    issue_site(layout, domain=public)
    layout.resolver = lambda host: [{'ip': '172.67.153.52', 'canonical': host}]
    layout.clpctl = script(Path(layout.work_root).parent / 'clpctl-cf-fail', 'exit 1')
    marker = tmp_path / 'acme-called'
    layout.acme = script(Path(layout.work_root).parent / 'acme-mark', 'touch "%s"' % marker)
    with pytest.raises(ssl.SslError) as error:
        ssl.execute({'action': 'letsencrypt', 'domain': public, 'email': 'ops@example.com',
                     'dns_mode': 'builtin'}, layout)
    assert error.value.code == 'cloudflare_origin' and 'Full' in error.value.message
    assert not marker.exists()          # no DNS-01 against a zone we do not serve


STOCK_REDIRECT = '''  access_log x;

  if ($scheme != "https") {
    rewrite ^ https://$host$request_uri permanent;
  }

'''


def test_acme_challenge_stays_on_http_behind_cloudflare():
    out = ssl.acme_http_text(STOCK_REDIRECT)
    assert ssl.ACME_BEGIN in out and ssl.ACME_END in out
    assert 'if ($scheme != "https")' not in out
    assert 'acme-challenge' in out and 'rewrite ^ https://$host$request_uri permanent;' in out
    assert ssl.acme_http_text(out) == out                 # idempotent
    assert ssl.acme_http_text('server { listen 80; }') == 'server { listen 80; }'


@pytest.mark.parametrize('dns_mode', ['builtin', 'cloudflare'])
def test_cloudflare_proxy_patches_vhost_before_http01(layout, dns_mode):
    public = 'shop.example.com'
    issue_site(layout, domain=public)
    vhost = Path(layout.sites_enabled) / (public + '.conf')
    vhost.write_text(vhost.read_text().replace('server {', 'server {\n' + STOCK_REDIRECT, 1))
    layout.resolver = lambda host: [{'ip': '172.67.153.52', 'canonical': host}]
    key, cert = _le_pair(layout, public)
    layout.clpctl = script(Path(layout.work_root).parent / 'clpctl-cf2',
                           'grep -q "BEGIN KATMAN ACME HTTP" "%s" || exit 1\n'
                           'cp "%s" "%s"; cp "%s" "%s"' % (vhost,
                               cert, layout.ssl_directory / (public + '.crt'),
                               key, layout.ssl_directory / (public + '.key')))
    payload = ssl.execute({'action': 'letsencrypt', 'domain': public,
                           'email': 'ops@example.com', 'dns_mode': dns_mode}, layout)
    assert payload['method'] == 'http-01'
    assert ssl.ACME_BEGIN in vhost.read_text()


def test_acme_exception_can_patch_remaining_stock_blocks():
    patched = ssl.acme_http_text(STOCK_REDIRECT)
    out = ssl.acme_http_text(patched + STOCK_REDIRECT)
    assert out.count(ssl.ACME_BEGIN) == 2
    assert 'if ($scheme != "https")' not in out
    assert ssl.acme_http_text(out) == out


def test_acme_exception_covers_existing_and_new_managed_force_https():
    legacy = (ssl.FORCE_BEGIN + '\n'
              '  if ($scheme != "https") {\n'
              '    return 301 https://$host$request_uri;\n'
              '  }\n' + ssl.FORCE_END + '\n')
    out = ssl.acme_http_text(legacy + STOCK_REDIRECT)
    assert out.count(ssl.ACME_BEGIN) == 2
    assert 'if ($scheme != "https")' not in out
    assert 'return 301 https://$host$request_uri;' in out
    assert ssl.acme_http_text(out) == out
    assert ssl.ACME_BEGIN in ssl.force_directive()


def test_acme_exception_rolls_back_if_nginx_rejects_it(layout):
    vhost = make_vhost(layout, extra=STOCK_REDIRECT)
    original = vhost.read_bytes()
    layout.nginx = script(Path(layout.work_root).parent / 'reject-acme',
                          'if grep -q "BEGIN KATMAN ACME HTTP" "%s"; then exit 1; fi' % vhost)
    with pytest.raises(ssl.SslError) as error:
        ssl._allow_acme_over_http(layout, DOMAIN)
    assert error.value.rolled_back
    assert vhost.read_bytes() == original


@pytest.fixture
def intermediate_chain(layout, tmp_path):
    root, root_key = make_ca(layout)

    def signed(name, issuer, issuer_key, extensions):
        key, csr, cert = [tmp_path / (name + suffix) for suffix in ('.key', '.csr', '.crt')]
        ext = tmp_path / (name + '.ext')
        ext.write_text(extensions)
        subprocess.run([layout.openssl, 'req', '-new', '-newkey', 'ec',
                        '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                        '-keyout', str(key), '-out', str(csr), '-subj', '/CN=' + name],
                       check=True, capture_output=True)
        subprocess.run([layout.openssl, 'x509', '-req', '-in', str(csr),
                        '-CA', str(issuer), '-CAkey', str(issuer_key), '-CAcreateserial',
                        '-days', '30', '-extfile', str(ext), '-out', str(cert)],
                       check=True, capture_output=True)
        return key, cert

    intermediate_key, intermediate = signed('intermediate', root, root_key,
        'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n')
    _key, leaf = signed('leaf', intermediate, intermediate_key,
        'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
        'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:shop.example.com\n')
    bundle = tmp_path / 'fullchain.pem'
    bundle.write_bytes(leaf.read_bytes() + intermediate.read_bytes())
    layout.system_ca_directory = layout.ca_directory
    subprocess.run([layout.openssl, 'rehash', str(layout.system_ca_directory)],
                   check=True, capture_output=True)
    return leaf, intermediate, root, bundle


def test_chain_validation_uses_bundled_intermediate(layout, intermediate_chain):
    leaf, _intermediate, _root, bundle = intermediate_chain
    assert ssl._chain_valid(layout, leaf, 'letsencrypt') == (False, 'chain_untrusted')
    assert ssl._chain_valid(layout, bundle, 'letsencrypt') == (True, None)
    assert ssl._chain_valid(layout, bundle, 'local-ca') == (True, None)


def test_chain_validation_does_not_trust_bundled_root(layout, intermediate_chain, tmp_path):
    _leaf, _intermediate, root, bundle = intermediate_chain
    bundle.write_bytes(bundle.read_bytes() + root.read_bytes())
    empty_trust = tmp_path / 'empty-trust'
    empty_trust.mkdir()
    layout.system_ca_directory = empty_trust
    assert ssl._chain_valid(layout, bundle, 'letsencrypt') == (False, 'chain_untrusted')


def test_http01_hardens_acme_dir_before_clpctl(monkeypatch, tmp_path):
    hook = tmp_path / 'hardening'
    hook.write_text('')
    calls = []
    monkeypatch.setattr(ssl, 'HARDENING', str(hook))

    def fake_run(argv, timeout=60, env=None):
        calls.append([str(a) for a in argv])
        raise ssl.SslError('stop', 'stop')
    monkeypatch.setattr(ssl, 'run', fake_run)
    layout = type('L', (), {'clpctl': str(hook)})()
    # A failed acme hardening aborts the issuance: clpctl never runs.
    with pytest.raises(ssl.SslError):
        ssl._http01(layout, 'a.test', [])
    assert calls == [[str(hook), 'acme']]



# --- own certificate ----------------------------------------------------------

def _pair(layout, tmp_path, name, days='30'):
    key, crt = tmp_path / 'own.key', tmp_path / 'own.crt'
    subprocess.run([layout.openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key),
                    '-out', str(crt), '-days', days, '-subj', '/CN=Own CA', '-addext', 'subjectAltName=DNS:' + name],
                   check=True, capture_output=True)
    return key.read_text(), crt.read_text()


def _upload(layout, key, crt):
    return ssl.execute({'action': 'upload', 'domain': DOMAIN, 'private_key': key, 'certificate': crt}, layout)


def test_upload_installs_a_checked_pair_and_never_returns_the_key(layout, tmp_path):
    issue_site(layout)
    key, crt = _pair(layout, tmp_path, '*.demo.test')
    other = (layout.ca_directory / 'ca.crt').read_text()
    out = _upload(layout, key, other + crt)           # leaf need not be first
    assert out['status'] == 'ok' and out['trusted'] is False and 'PRIVATE' not in json.dumps(out)
    live = Path(layout.ssl_directory, DOMAIN + '.crt').read_text()
    assert live.startswith(crt.strip()) and other.strip() in live
    assert stat.S_IMODE(os.stat(Path(layout.ssl_directory, DOMAIN + '.key')).st_mode) == 0o600
    status = ssl.execute({'action': 'status', 'domain': DOMAIN}, layout)
    assert status['source'] == 'imported' and status['key_matches']
    assert 'PRIVATE' not in Path(layout.audit_log).read_text()


@pytest.mark.parametrize('case,code', [
    ('name', 'certificate_name'), ('mismatch', 'key_mismatch'), ('garbage', 'invalid_certificate'),
    ('nokey', 'invalid_key'), ('encrypted', 'key_encrypted')])
def test_upload_refuses_a_wrong_pair_and_keeps_the_old_one(layout, tmp_path, case, code):
    issue_site(layout)
    path = Path(layout.ssl_directory, DOMAIN + '.crt')
    before = path.read_bytes()
    key, crt = _pair(layout, tmp_path, 'baska.test' if case == 'name' else DOMAIN)
    if case == 'mismatch':
        crt = _pair(layout, tmp_path, DOMAIN)[1]
    crt = 'x' if case == 'garbage' else crt
    key = {'nokey': 'x', 'encrypted': '-----BEGIN ENCRYPTED PRIVATE KEY-----'}.get(case, key)
    with pytest.raises(ssl.SslError) as error:
        _upload(layout, key, crt)
    assert error.value.code == code and path.read_bytes() == before


def test_upload_rolls_back_when_the_panel_cannot_register_it(layout, tmp_path):
    import dataclasses
    issue_site(layout)
    path = Path(layout.ssl_directory, DOMAIN + '.crt')
    before = path.read_bytes()
    broken = dataclasses.replace(layout, clpctl=script(tmp_path / 'clpctl', 'exit 1'))
    with pytest.raises(ssl.SslError):
        _upload(broken, *_pair(layout, tmp_path, DOMAIN))
    assert path.read_bytes() == before


def _dns01_site(layout, tmp_path):
    public = 'shop.example.com'
    issue_site(layout, domain=public)
    layout.pdns_key = tmp_path / 'api.key'
    layout.pdns_key.write_text('a' * 64)
    dump = tmp_path / 'acme.log'
    layout.acme = _recording_acme(layout, public, dump)
    ssl.execute({'action': 'letsencrypt', 'domain': public, 'email': 'ops@example.com',
                 'dns_mode': 'builtin'}, layout)
    return public, layout.renew_directory / (public + '.json'), dump


def test_dns01_certificate_is_renewed_in_its_last_days(layout, tmp_path):
    public, record, dump = _dns01_site(layout, tmp_path)
    assert json.loads(record.read_text())['dns_mode'] == 'builtin'
    dump.write_text('')
    assert ssl.execute({'action': 'renew'}, layout) == {
        'status': 'ok', 'renewed': [], 'failed': [], 'kept': 1}
    assert dump.read_text() == ''
    layout.now = lambda: datetime.now(UTC) + timedelta(days=70)
    assert ssl.execute({'action': 'renew'}, layout)['renewed'] == [public]
    assert '--issue --dns dns_pdns' in dump.read_text() and '--force' in dump.read_text()


def test_failed_renewal_is_reported_and_kept_for_the_next_day(layout, tmp_path):
    public, record, _dump = _dns01_site(layout, tmp_path)
    layout.now = lambda: datetime.now(UTC) + timedelta(days=70)
    layout.acme = script(tmp_path / 'acme-broken', 'exit 1')
    result = ssl.execute({'action': 'renew'}, layout)
    assert result['status'] == 'error'
    assert result['failed'] == [{'domain': public, 'code': 'letsencrypt_failed'}]
    assert record.exists()


def test_renewal_note_goes_away_with_the_site(layout, tmp_path):
    public, record, _dump = _dns01_site(layout, tmp_path)
    (layout.sites_enabled / (public + '.conf')).unlink()
    assert ssl.execute({'action': 'renew'}, layout)['status'] == 'ok'
    assert not record.exists()


def test_one_untrusted_vhost_does_not_break_the_status_of_others(layout):
    issue_site(layout, domain=DOMAIN)
    (layout.sites_enabled / 'odd.conf').symlink_to(layout.sites_enabled / (DOMAIN + '.conf'))
    assert ssl.execute({'action': 'status', 'domain': DOMAIN}, layout)['available'] is True
