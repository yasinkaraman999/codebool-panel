"""Domain alias helper: vhost editing, SAN merge, rollback and concurrency.

The tests run the real OpenSSL binary against a throwaway local CA; only nginx
and systemctl are faked. `require_root` stays False so no test needs root.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import threading
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
MODULE = ROOT / 'ops' / 'alias_helper.py'
OPENSSL = shutil.which('openssl') or '/usr/bin/openssl'
TARGET = 'primary.test'
ALIAS = 'alias.test'


def load_helper():
    loader = SourceFileLoader('alias_helper_under_test', str(MODULE))
    spec = importlib.util.spec_from_loader('alias_helper_under_test', loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules['alias_helper_under_test'] = module
    spec.loader.exec_module(module)
    module.LAYOUT = module.Layout()
    return module


helper = load_helper()


def openssl(*args):
    process = subprocess.run([OPENSSL, *args], capture_output=True, check=False)
    assert process.returncode == 0, process.stderr.decode()
    return process.stdout


def make_ca(directory):
    directory.mkdir(parents=True)
    key, cert = directory / 'ca.key', directory / 'ca.crt'
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key),
            '-out', str(cert), '-subj', '/CN=Alias Test CA', '-days', '30', '-sha256')
    os.chmod(key, 0o600)
    os.chmod(cert, 0o600)
    return cert, key


def make_cert(layout, domain, sans, *, self_signed=True):
    key = layout.ssl_directory / (domain + '.key')
    cert = layout.ssl_directory / (domain + '.crt')
    openssl('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048',
            '-out', str(key))
    os.chmod(key, 0o600)
    alt = 'subjectAltName=' + ','.join('DNS:' + name for name in sans)
    if self_signed:
        openssl('req', '-x509', '-new', '-key', str(key), '-out', str(cert),
                '-subj', '/CN=' + domain, '-days', '30', '-sha256', '-addext', alt)
    else:
        csr = layout.work_root / (domain + '.csr')
        openssl('req', '-new', '-key', str(key), '-out', str(csr), '-subj', '/CN=' + domain)
        ext = layout.work_root / (domain + '.cnf')
        ext.write_text('basicConstraints=critical,CA:FALSE\n'
                       'keyUsage=critical,digitalSignature,keyEncipherment\n'
                       'extendedKeyUsage=serverAuth\n' + alt + '\n')
        openssl('x509', '-req', '-in', str(csr), '-CA', str(layout.ca_directory / 'ca.crt'),
                '-CAkey', str(layout.ca_directory / 'ca.key'), '-set_serial', '0x01',
                '-days', '30', '-sha256', '-extfile', str(ext), '-out', str(cert))
    os.chmod(cert, 0o644)
    return key, cert


VHOST = '''server {{
  listen 443 ssl;
  server_name {target};
  root /home/demo/htdocs/{target};

  ssl_certificate_key {ssl}/{target}.key;
  ssl_certificate {ssl}/{target}.crt;

# BEGIN CLOUDPANEL WAF (managed; do not edit)
    modsecurity on;
# END CLOUDPANEL WAF
}}

server {{
  listen 127.0.0.1:8080;
  server_name {target};
  root /home/demo/htdocs/{target};
# BEGIN CLOUDPANEL WAF UPSTREAM (managed; do not edit)
    modsecurity off;
# END CLOUDPANEL WAF UPSTREAM
}}
'''


@pytest.fixture
def layout(tmp_path):
    sites = tmp_path / 'sites-enabled'
    ssl = tmp_path / 'ssl-certificates'
    ca = tmp_path / 'ca'
    backups = tmp_path / 'backups'
    work = tmp_path / 'work'
    for path in (sites, ssl, backups, work):
        path.mkdir(parents=True)
    make_ca(ca)
    value = helper.Layout(
        sites_enabled=sites, ssl_directory=ssl, ca_directory=ca,
        backup_root=backups, lock_path=tmp_path / 'alias.lock',
        audit_log=tmp_path / 'alias.log', work_root=work,
        nginx='/usr/sbin/nginx', systemctl='/usr/bin/systemctl',
        openssl=OPENSSL, require_root=False)
    (sites / (TARGET + '.conf')).write_text(VHOST.format(target=TARGET, ssl=ssl))
    make_cert(value, TARGET, [TARGET, 'www.' + TARGET], self_signed=False)
    return value


@pytest.fixture
def fake_commands(monkeypatch):
    real = helper.run_command

    def install(fail_nginx=False, fail_reload=False):
        def run(argv, timeout=60):
            name = Path(str(argv[0])).name
            if name == 'nginx':
                if fail_nginx:
                    raise helper.AliasError('nginx_test_failed', 'fake nginx failure')
                return b''
            if name == 'systemctl':
                if fail_reload:
                    raise helper.AliasError('nginx_reload_failed', 'fake reload failure')
                return b''
            return real(argv, timeout)
        monkeypatch.setattr(helper, 'run_command', run)
        return run

    return install


def cert_sans(layout, domain=TARGET):
    return helper.certificate_sans(layout.ssl_directory / (domain + '.crt'), layout)


def test_validate_hostname_rejects_wildcard_uppercase_and_single_label():
    for value in ('*' , 'Alias.test', 'alias_test', 'alias', '-bad.test',
                  'bad-.test', 'a..test', 'a.test.'):
        with pytest.raises(helper.AliasError):
            helper.validate_hostname(value)
    assert helper.validate_hostname('tralias.test') == 'tralias.test'


def test_add_server_name_is_idempotent_and_keeps_markers(layout):
    path = layout.sites_enabled / (TARGET + '.conf')
    original = path.read_text()
    updated, changed = helper.add_server_name(original, TARGET, ALIAS)
    assert changed
    assert updated.count('server_name ' + TARGET + ' ' + ALIAS + ';') == 2
    assert '# BEGIN CLOUDPANEL WAF' in updated
    again, changed_again = helper.add_server_name(updated, TARGET, ALIAS)
    assert again == updated and not changed_again


def test_remove_server_name_keeps_primary_and_is_idempotent():
    text = VHOST.format(target=TARGET, ssl='/x')
    with_alias, _ = helper.add_server_name(text, TARGET, ALIAS)
    updated, changed = helper.remove_server_name(with_alias, TARGET, ALIAS)
    assert changed and ALIAS not in updated
    assert updated.count('server_name ' + TARGET + ';') == 2
    again, changed_again = helper.remove_server_name(updated, TARGET, ALIAS)
    assert again == updated and not changed_again


def test_merge_sans_deduplicates_preserves_primary_and_caps_at_100():
    merged = helper.merge_sans([TARGET, 'www.' + TARGET, TARGET.upper()],
                               add=[ALIAS, ALIAS], required=[TARGET])
    assert merged == [TARGET, 'www.' + TARGET, ALIAS]
    with pytest.raises(helper.AliasError):
        helper.merge_sans([f'h{i}.test' for i in range(100)], add=[ALIAS])
    assert len(helper.merge_sans([f'h{i}.test' for i in range(99)],
                                 add=[ALIAS])) == 100


def test_cert_paths_refuse_non_cloudpanel_layout(layout):
    text = VHOST.format(target=TARGET, ssl='/etc/nginx/other').replace(
        'server_name ' + TARGET + ';', 'server_name ' + TARGET + ';')
    with pytest.raises(helper.AliasError):
        helper.cert_paths(text, TARGET, layout)


def test_hostname_conflict_and_apex_are_refused(layout, fake_commands):
    fake_commands()
    other = layout.sites_enabled / 'other.test.conf'
    other.write_text('server {\n  listen 443 ssl;\n  server_name other.test;\n}\n')
    with pytest.raises(helper.AliasError) as error:
        helper.execute({'action': 'add', 'hostname': 'other.test',
                        'target_domain': TARGET}, layout)
    assert error.value.code == 'hostname_in_use'

    parent = layout.sites_enabled / 'sub.parent.test.conf'
    parent.write_text('server {\n  listen 443 ssl;\n  server_name sub.parent.test;\n}\n')
    with pytest.raises(helper.AliasError) as error:
        helper.execute({'action': 'add', 'hostname': 'parent.test',
                        'target_domain': TARGET}, layout)
    assert error.value.code == 'apex_of_zone'

    with pytest.raises(helper.AliasError) as error:
        helper.execute({'action': 'add', 'hostname': TARGET,
                        'target_domain': TARGET}, layout)
    assert error.value.code == 'alias_is_target'


def test_add_and_remove_are_idempotent_and_reissue_with_local_ca(layout, fake_commands):
    fake_commands()
    request = {'action': 'add', 'hostname': ALIAS, 'target_domain': TARGET}
    first = helper.execute(request, layout)
    assert first['status'] == 'ok'
    assert first['server_name_added'] is True
    assert first['cert_reissued'] is True
    vhost = (layout.sites_enabled / (TARGET + '.conf')).read_text()
    assert vhost.count('server_name ' + TARGET + ' ' + ALIAS + ';') == 2
    assert cert_sans(layout) == [TARGET, 'www.' + TARGET, ALIAS]
    issuer = openssl('x509', '-in', str(layout.ssl_directory / (TARGET + '.crt')),
                     '-noout', '-issuer').decode()
    assert 'Alias Test CA' in issuer
    openssl('verify', '-CAfile', str(layout.ca_directory / 'ca.crt'),
            '-purpose', 'sslserver', '-verify_hostname', ALIAS,
            str(layout.ssl_directory / (TARGET + '.crt')))
    assert (layout.ssl_directory / (TARGET + '.key')).stat().st_mode & 0o777 == 0o600
    assert (layout.ssl_directory / (TARGET + '.crt')).stat().st_mode & 0o777 == 0o644

    cert_before = (layout.ssl_directory / (TARGET + '.crt')).read_bytes()
    second = helper.execute(request, layout)
    assert second['status'] == 'ok'
    assert second['server_name_added'] is False
    assert second['cert_reissued'] is False
    assert (layout.ssl_directory / (TARGET + '.crt')).read_bytes() == cert_before

    removed = helper.execute({'action': 'remove', 'hostname': ALIAS,
                              'target_domain': TARGET}, layout)
    assert removed['status'] == 'ok' and removed['cert_reissued'] is True
    vhost = (layout.sites_enabled / (TARGET + '.conf')).read_text()
    assert ALIAS not in vhost
    assert cert_sans(layout) == [TARGET, 'www.' + TARGET]

    noop = helper.execute({'action': 'remove', 'hostname': ALIAS,
                           'target_domain': TARGET}, layout)
    assert noop['status'] == 'ok'
    assert noop['server_name_added'] is False
    assert noop['cert_reissued'] is False


def test_nginx_failure_rolls_back_every_touched_file(layout, fake_commands):
    fake_commands(fail_nginx=True)
    vhost = layout.sites_enabled / (TARGET + '.conf')
    cert = layout.ssl_directory / (TARGET + '.crt')
    key = layout.ssl_directory / (TARGET + '.key')
    original = (vhost.read_bytes(), cert.read_bytes(), key.read_bytes())
    with pytest.raises(helper.AliasError) as error:
        helper.execute({'action': 'add', 'hostname': ALIAS,
                        'target_domain': TARGET}, layout)
    assert error.value.code == 'nginx_test_failed'
    assert (vhost.read_bytes(), cert.read_bytes(), key.read_bytes()) == original
    assert ALIAS not in vhost.read_text()
    assert key.stat().st_mode & 0o777 == 0o600


def test_two_parallel_adds_serialize_and_both_land_in_sans(layout, fake_commands):
    fake_commands()
    errors = []
    barrier = threading.Barrier(2)

    def worker(name):
        try:
            barrier.wait(timeout=5)
            helper.execute({'action': 'add', 'hostname': name,
                            'target_domain': TARGET}, layout)
        except Exception as exc:  # noqa: BLE001 - reported by the assertion below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(name,))
               for name in ('one.alias.test', 'two.alias.test')]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not errors
    assert sorted(cert_sans(layout)) == sorted([TARGET, 'www.' + TARGET,
                                                'one.alias.test', 'two.alias.test'])
    vhost = (layout.sites_enabled / (TARGET + '.conf')).read_text()
    assert vhost.count('one.alias.test') == 2
    assert vhost.count('two.alias.test') == 2


def test_status_reports_presence_and_sans(layout, fake_commands):
    fake_commands()
    missing = helper.execute({'action': 'status', 'hostname': ALIAS}, layout)
    assert missing['present'] is False and missing['server_name'] is None
    helper.execute({'action': 'add', 'hostname': ALIAS,
                    'target_domain': TARGET}, layout)
    present = helper.execute({'action': 'status', 'hostname': ALIAS}, layout)
    assert present['present'] is True
    assert ALIAS in present['server_name']
    assert ALIAS in present['cert_sans']


def test_cli_emits_json_and_never_prints_key_material(layout, fake_commands, monkeypatch):
    fake_commands()
    monkeypatch.setattr(helper, 'LAYOUT', layout)
    source = type('Source', (), {'read': lambda self, size: json.dumps(
        {'action': 'add', 'hostname': ALIAS, 'target_domain': TARGET}).encode()})()
    sink = type('Sink', (), {'write': lambda self, value: setattr(self, 'value', value),
                             'flush': lambda self: None})()
    code = helper.cli(source, sink)
    assert code == 0
    payload = json.loads(sink.value)
    assert payload['status'] == 'ok'
    assert 'PRIVATE KEY' not in sink.value


def test_invalid_request_returns_error_json(layout, monkeypatch):
    monkeypatch.setattr(helper, 'LAYOUT', layout)
    source = type('Source', (), {'read': lambda self, size: b'{not json'})()
    sink = type('Sink', (), {'write': lambda self, value: setattr(self, 'value', value),
                             'flush': lambda self: None})()
    code = helper.cli(source, sink)
    assert code == 1
    assert json.loads(sink.value)['status'] == 'error'


def test_certificate_issuance_failure_leaves_vhost_unchanged(layout, fake_commands):
    fake_commands()
    (layout.ca_directory / 'ca.key').unlink()
    vhost = layout.sites_enabled / (TARGET + '.conf')
    cert = layout.ssl_directory / (TARGET + '.crt')
    original = (vhost.read_bytes(), cert.read_bytes())
    with pytest.raises(helper.AliasError) as error:
        helper.execute({'action': 'add', 'hostname': ALIAS,
                        'target_domain': TARGET}, layout)
    assert error.value.code == 'ca_missing'
    assert (vhost.read_bytes(), cert.read_bytes()) == original


def test_reload_failure_rolls_back_the_transaction(layout, fake_commands):
    fake_commands(fail_reload=True)
    vhost = layout.sites_enabled / (TARGET + '.conf')
    cert = layout.ssl_directory / (TARGET + '.crt')
    key = layout.ssl_directory / (TARGET + '.key')
    original = (vhost.read_bytes(), cert.read_bytes(), key.read_bytes())
    with pytest.raises(helper.AliasError) as error:
        helper.execute({'action': 'add', 'hostname': ALIAS,
                        'target_domain': TARGET}, layout)
    assert error.value.code == 'nginx_reload_failed'
    assert (vhost.read_bytes(), cert.read_bytes(), key.read_bytes()) == original


def test_add_does_not_adopt_a_www_redirect_block(layout, fake_commands):
    fake_commands()
    vhost = layout.sites_enabled / (TARGET + '.conf')
    text = vhost.read_text()
    redirect = ('server {\n  listen 80;\n  server_name www.' + TARGET + ';\n'
                '  return 301 https://' + TARGET + '$request_uri;\n}\n\n')
    vhost.write_text(redirect + text)
    with pytest.raises(helper.AliasError) as error:
        helper.execute({'action': 'add', 'hostname': 'www.' + TARGET,
                        'target_domain': TARGET}, layout)
    assert error.value.code == 'hostname_in_use'
    assert vhost.read_text() == redirect + text


def test_existing_vhost_file_refuses_alias_even_without_server_name(layout, fake_commands):
    fake_commands()
    (layout.sites_enabled / (ALIAS + '.conf')).write_text('server { listen 80; }\n')
    with pytest.raises(helper.AliasError) as error:
        helper.execute({'action': 'add', 'hostname': ALIAS,
                        'target_domain': TARGET}, layout)
    assert error.value.code == 'hostname_in_use'


def test_remove_does_not_touch_a_www_redirect_block(layout, fake_commands):
    fake_commands()
    vhost = layout.sites_enabled / (TARGET + '.conf')
    text = vhost.read_text()
    redirect = ('server {\n  listen 80;\n  server_name www.' + TARGET + ';\n'
                '  return 301 https://' + TARGET + '$request_uri;\n}\n\n')
    vhost.write_text(redirect + text)
    cert = layout.ssl_directory / (TARGET + '.crt')
    before_vhost, before_cert = vhost.read_bytes(), cert.read_bytes()
    result = helper.execute({'action': 'remove', 'hostname': 'www.' + TARGET,
                             'target_domain': TARGET}, layout)
    assert result['status'] == 'ok'
    assert result['cert_reissued'] is False
    assert (vhost.read_bytes(), cert.read_bytes()) == (before_vhost, before_cert)
