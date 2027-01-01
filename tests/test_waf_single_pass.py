"""Single-pass WAF contract plus the Varnish disable guard.

CloudPanel's PHP vhost keeps two server blocks in one file: the public TLS
block and an internal plain-HTTP block on the loopback proxy target. Applying
ModSecurity to both makes every public request cross the CRS engine twice
(two audit transactions for one request). The patcher must keep exactly one
engine evaluation, while the internal block stays loopback-only so direct
external access cannot bypass the WAF.
"""
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'ops' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


waf = load_module('cloudpanel_waf_nginx_single_pass', 'cloudpanel-waf-nginx.py')

PHP_DOUBLE_VHOST = (
    'server {\n'
    '    listen 80;\n'
    '    listen [::]:80;\n'
    '    listen 443 quic;\n'
    '    listen 443 ssl;\n'
    '    listen [::]:443 quic;\n'
    '    listen [::]:443 ssl;\n'
    '    server_name app.test;\n'
    '    root /home/ksphp/htdocs/app.test;\n'
    '    if ($scheme != "https") {\n'
    '        rewrite ^ https://$host$request_uri permanent;\n'
    '    }\n'
    '    location / {\n'
    '        proxy_pass http://127.0.0.1:8080;\n'
    '        proxy_set_header Host $host;\n'
    '    }\n'
    '}\n'
    'server {\n'
    '    listen 8080;\n'
    '    listen [::]:8080;\n'
    '    server_name app.test;\n'
    '    root /home/ksphp/htdocs/app.test;\n'
    '    try_files $uri $uri/ /index.php?$args;\n'
    '    index index.php index.html;\n'
    '    location ~ \\.php$ {\n'
    '        include fastcgi_params;\n'
    '        fastcgi_pass 127.0.0.1:18001;\n'
    '    }\n'
    '}\n'
)

MAIN = (
    '# BEGIN CLOUDPANEL WAF MODE (managed; do not edit)\n'
    'SecRuleEngine DetectionOnly\n'
    '# END CLOUDPANEL WAF MODE\n'
    'Include /usr/share/modsecurity-crs/crs-setup.conf\n'
)


def make_root(tmp_path, files=None):
    root = tmp_path / 'nginx'
    (root / 'sites-enabled').mkdir(parents=True)
    (root / 'modsecurity').mkdir(parents=True)
    (root / 'modsecurity' / 'main.conf').write_text(MAIN)
    (root / 'nginx.conf').write_text(
        'events {}\nhttp {\n    include %s;\n}\n'
        % (root / 'sites-enabled' / '*.conf'))
    for name, text in (files or {'app.test.conf': PHP_DOUBLE_VHOST}).items():
        (root / 'sites-enabled' / name).write_text(text)
    return root


def apply(root, domains):
    return waf.apply_domains(root, root / 'modsecurity', domains,
                             nginx='/usr/bin/true', reload_nginx=False,
                             strict_owner=False)


def split_blocks(text):
    """Return the two server-block bodies in file order."""
    marker = waf.mask(text)
    return [text[brace + 1:close] for _, brace, close in waf.server_blocks(marker)]


def test_php_vhost_has_exactly_one_waf_evaluation(tmp_path):
    root = make_root(tmp_path)
    assert apply(root, ['app.test']) == {'app.test': 'changed'}
    text = (root / 'sites-enabled/app.test.conf').read_text()
    assert text.count(waf.WAF_BEGIN) == 1
    assert text.count('modsecurity on;') == 1
    public, internal = split_blocks(text)
    assert waf.WAF_BEGIN in public
    assert waf.WAF_BEGIN not in internal
    assert waf.UPSTREAM_BEGIN in internal
    assert internal.count('modsecurity off;') == 1
    assert 'modsecurity_rules_file' not in internal


def test_internal_block_is_loopback_only(tmp_path):
    root = make_root(tmp_path)
    apply(root, ['app.test'])
    text = (root / 'sites-enabled/app.test.conf').read_text()
    assert 'listen 127.0.0.1:8080;' in text
    assert 'listen [::1]:8080;' in text
    assert 'listen 8080;' not in text
    assert 'listen [::]:8080;' not in text


def test_apply_twice_is_byte_identical(tmp_path):
    root = make_root(tmp_path)
    apply(root, ['app.test'])
    first = (root / 'sites-enabled/app.test.conf').read_text()
    assert apply(root, ['app.test']) == {'app.test': 'unchanged'}
    assert (root / 'sites-enabled/app.test.conf').read_text() == first


def test_proxy_pass_stays_single_and_public_block_keeps_waf(tmp_path):
    root = make_root(tmp_path)
    apply(root, ['app.test'])
    text = (root / 'sites-enabled/app.test.conf').read_text()
    assert text.count('proxy_pass http://127.0.0.1:8080;') == 1
    public = split_blocks(text)[0]
    assert 'modsecurity on;' in public
    assert 'modsecurity_rules_file' not in public
    assert (root / 'nginx.conf').read_text().count('modsecurity_rules_file') == 1


def test_migrates_a_double_patched_vhost_to_single_pass(tmp_path):
    root = make_root(tmp_path)
    apply(root, ['app.test'])
    before = (root / 'sites-enabled/app.test.conf').read_text()
    # Simulate the old patcher: a managed block in the internal block too.
    legacy_block = (
        '# BEGIN CLOUDPANEL WAF (managed; do not edit)\n'
        '    modsecurity on;\n'
        '    modsecurity_rules_file %s;\n'
        '    modsecurity_rules_file %s;\n'
        '# END CLOUDPANEL WAF\n'
        % (root / 'modsecurity/main.conf',
           root / 'modsecurity/site-mode/app.test.conf'))
    blocks = waf.server_blocks(waf.mask(before))
    close = blocks[1][2]
    legacy = before[:close] + legacy_block + before[close:]
    (root / 'sites-enabled/app.test.conf').write_text(legacy)
    assert apply(root, ['app.test']) == {'app.test': 'changed'}
    text = (root / 'sites-enabled/app.test.conf').read_text()
    assert text.count(waf.WAF_BEGIN) == 1
    assert text == before


def test_non_proxied_8080_still_gets_the_waf(tmp_path):
    # A standalone :8080 server is public traffic, not an internal upstream.
    standalone = (
        'server {\n'
        '    listen 8080;\n'
        '    server_name app.test;\n'
        '    root /srv/www;\n'
        '}\n'
    )
    root = make_root(tmp_path, {'app.test.conf': standalone})
    apply(root, ['app.test'])
    text = (root / 'sites-enabled/app.test.conf').read_text()
    assert text.count('modsecurity on;') == 1
    assert 'listen 8080;' in text
    assert waf.UPSTREAM_BEGIN not in text


# --- Varnish disable guard -------------------------------------------------

VARNISH = (ROOT / 'ops' / 'disable-varnish.sh').read_text()


def test_varnish_disable_is_reversible_and_guarded():
    assert 'systemctl stop "$SERVICE"' in VARNISH
    assert 'systemctl disable "$SERVICE"' in VARNISH
    assert 'systemctl enable --now ${SERVICE}' in VARNISH
    assert "grep -RIn" in VARNISH and '6081' in VARNISH
    assert 'refusing: nginx still references varnish port 6081' in VARNISH
    assert 'exit 3' in VARNISH


def test_varnish_disable_is_idempotent_and_documented():
    assert 'already disabled' in VARNISH
    assert '--status' in VARNISH and '--dry-run' in VARNISH
    assert '/var/lib/cloudpanel-varnish' in VARNISH


def test_varnish_disable_refuses_when_a_vhost_uses_6081(tmp_path):
    nginx = tmp_path / 'nginx'
    nginx.mkdir()
    (nginx / 'site.conf').write_text(
        'server { listen 443 ssl; proxy_pass http://127.0.0.1:6081; }\n')
    env = {'PATH': '/usr/bin:/bin', 'NGINX_ROOT': str(nginx)}
    import subprocess
    result = subprocess.run(['bash', str(ROOT / 'ops' / 'disable-varnish.sh'),
                             '--status'], capture_output=True, text=True, env=env)
    assert result.returncode == 3
    assert '6081' in result.stderr


def test_return_only_sni_sink_is_not_patched(tmp_path):
    tunnel = (
        'server {\n'
        '    listen 443 ssl;\n'
        '    server_name tunnel-origin.internal;\n'
        '    return 444;\n'
        '}\n'
    )
    root = make_root(tmp_path, {'tunnel-origin.internal.conf': tunnel})
    statuses = apply(root, ['tunnel-origin.internal'])
    assert statuses['tunnel-origin.internal'].startswith('skipped')
    assert (root / 'sites-enabled/tunnel-origin.internal.conf').read_text() == tunnel


def test_listener_change_uses_restart_not_reload(tmp_path):
    import subprocess
    root = make_root(tmp_path)
    log = tmp_path / 'calls.log'
    systemctl = tmp_path / 'systemctl'
    systemctl.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "%s"\nexit 0\n' % ('%s', log))
    systemctl.chmod(0o755)
    original = waf.SYSTEMCTL
    waf.SYSTEMCTL = str(systemctl)
    try:
        assert waf.apply_domains(root, root / 'modsecurity', ['app.test'],
                                 nginx='/usr/bin/true', reload_nginx=True,
                                 strict_owner=False) == {'app.test': 'changed'}
    finally:
        waf.SYSTEMCTL = original
    assert log.read_text().splitlines() == ['restart nginx']
