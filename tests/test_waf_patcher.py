"""Tests for the WAF vhost patcher (`ops/cloudpanel-waf-nginx.py`).

A stub `nginx`/`systemctl` stands in for the real binaries, so `nginx -t` and
the reload are asserted without touching the host. The vhost fixtures are the
reviewed CloudPanel reverse-proxy / PHP shapes already pinned by
`services/control-api/tests/test_runtime_baseline.py`.
"""
import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'ops' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


waf = load_module('cloudpanel_waf_nginx', 'cloudpanel-waf-nginx.py')

NODE_VHOST = (
    'server {\n'
    '    listen 443 ssl;\n'
    '    server_name app.test www.app.test;\n'
    '    root /home/ks111111111111411181/htdocs/app.test;\n'
    '    location / {\n'
    '        proxy_pass http://127.0.0.1:20337;\n'
    '    }\n'
    '}\n'
)

PHP_VHOST = (
    'server {\n'
    '    listen 80;\n'
    '    server_name app.test www.app.test;\n'
    '    return 301 https://$host$request_uri;\n'
    '}\n'
    'server {\n'
    '    listen 443 ssl;\n'
    '    server_name app.test www.app.test;\n'
    '    root /home/ksphp/htdocs/app.test;\n'
    '    index index.php;\n'
    '    location ~ \\.php$ {\n'
    '        include fastcgi_params;\n'
    '        fastcgi_pass unix:/run/php/php8.3-fpm-app.test.sock;\n'
    '    }\n'
    '}\n'
)

REDIRECT_VHOST = (
    'server {\n'
    '    listen 80;\n'
    '    server_name redirect.test;\n'
    '    return 301 https://$host$request_uri;\n'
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
    for name, text in (files or {'app.test.conf': NODE_VHOST}).items():
        (root / 'sites-enabled' / name).write_text(text)
    return root


def stub_command(tmp_path, name, label, code=0):
    path = tmp_path / name
    log = tmp_path / 'calls.log'
    path.write_text('#!/bin/sh\nprintf "%s\\n" "%s" >> "%s"\nexit %d\n'
                    % ('%s', label, log, code))
    path.chmod(0o755)
    return path


def call_log(tmp_path):
    log = tmp_path / 'calls.log'
    return log.read_text().splitlines() if log.exists() else []


def apply(root, domains, *, nginx=None, reload=False, dry_run=False):
    return waf.apply_domains(root, root / 'modsecurity', domains,
                             nginx=str(nginx) if nginx else '/usr/bin/true',
                             reload_nginx=reload, strict_owner=False,
                             dry_run=dry_run)


def set_mode(root, **kwargs):
    nginx = kwargs.pop('nginx', '/usr/bin/true')
    reload = kwargs.pop('reload', False)
    return waf.set_mode(root, root / 'modsecurity', nginx=str(nginx),
                        reload_nginx=reload, strict_owner=False, **kwargs)


# --- shape and idempotency -------------------------------------------------

def test_apply_adds_one_marker_block_with_module_and_rules(tmp_path):
    root = make_root(tmp_path)
    statuses = apply(root, ['app.test'])
    assert statuses == {'app.test': 'changed'}
    text = (root / 'sites-enabled/app.test.conf').read_text()
    assert text.count(waf.WAF_BEGIN) == 1
    assert text.count(waf.WAF_END) == 1
    assert text.count('modsecurity on;') == 1
    assert 'modsecurity_rules_file' not in text
    nginx_conf = (root / 'nginx.conf').read_text()
    assert nginx_conf.count('modsecurity_rules_file') == 1
    assert 'modsecurity_rules_file %s;' % (root / 'modsecurity/main.conf') in nginx_conf


def test_apply_twice_is_byte_identical(tmp_path):
    root = make_root(tmp_path)
    apply(root, ['app.test'])
    first = (root / 'sites-enabled/app.test.conf').read_text()
    statuses = apply(root, ['app.test'])
    second = (root / 'sites-enabled/app.test.conf').read_text()
    assert first == second
    assert statuses == {'app.test': 'unchanged'}


def test_proxy_pass_is_never_touched_or_duplicated(tmp_path):
    root = make_root(tmp_path)
    apply(root, ['app.test'])
    text = (root / 'sites-enabled/app.test.conf').read_text()
    assert re.findall(r'^\s*proxy_pass\s+([^;]+);', text, re.M) == \
        ['http://127.0.0.1:20337']


def test_php_vhost_is_patched_on_the_traffic_block_only(tmp_path):
    root = make_root(tmp_path, {'app.test.conf': PHP_VHOST})
    statuses = apply(root, ['app.test'])
    assert statuses == {'app.test': 'changed'}
    text = (root / 'sites-enabled/app.test.conf').read_text()
    assert text.count(waf.WAF_BEGIN) == 1
    assert 'fastcgi_pass unix:/run/php/php8.3-fpm-app.test.sock;' in text
    # The redirect-only :80 block must stay untouched.
    assert text.index('return 301') < text.index(waf.WAF_BEGIN)
    assert text.count('modsecurity on;') == 1


def test_redirect_only_vhost_is_skipped(tmp_path):
    root = make_root(tmp_path, {'redirect.test.conf': REDIRECT_VHOST})
    statuses = apply(root, ['redirect.test'])
    assert statuses['redirect.test'].startswith('skipped')
    assert (root / 'sites-enabled/redirect.test.conf').read_text() == REDIRECT_VHOST


def test_unbalanced_marker_fails_closed(tmp_path):
    broken = waf.WAF_BEGIN + '\n' + NODE_VHOST
    root = make_root(tmp_path, {'app.test.conf': broken})
    with pytest.raises(waf.VhostError):
        apply(root, ['app.test'])
    assert (root / 'sites-enabled/app.test.conf').read_text() == broken


def test_foreign_modsecurity_directive_fails_closed(tmp_path):
    foreign = NODE_VHOST.replace('    location / {', '    modsecurity on;\n    location / {')
    root = make_root(tmp_path, {'app.test.conf': foreign})
    with pytest.raises(waf.VhostError):
        apply(root, ['app.test'])
    assert (root / 'sites-enabled/app.test.conf').read_text() == foreign


def test_missing_main_conf_refuses_to_patch(tmp_path):
    root = make_root(tmp_path)
    (root / 'modsecurity/main.conf').unlink()
    with pytest.raises(waf.VhostError):
        apply(root, ['app.test'])
    assert (root / 'sites-enabled/app.test.conf').read_text() == NODE_VHOST


# --- rollback --------------------------------------------------------------

def test_nginx_test_failure_rolls_back_vhost_and_site_mode(tmp_path):
    root = make_root(tmp_path)
    failing = stub_command(tmp_path, 'nginx-fail', 'nginx -t', code=1)
    with pytest.raises(waf.VhostError):
        apply(root, ['app.test'], nginx=failing)
    assert (root / 'sites-enabled/app.test.conf').read_text() == NODE_VHOST
    assert not (root / 'modsecurity/site-modes.conf').exists()


def test_nginx_t_runs_before_restart_for_the_http_include(tmp_path):
    root = make_root(tmp_path)
    nginx = stub_command(tmp_path, 'nginx-ok', 'nginx -t')
    systemctl = stub_command(tmp_path, 'systemctl-ok', 'systemctl restart nginx')
    original = waf.SYSTEMCTL
    waf.SYSTEMCTL = str(systemctl)
    try:
        apply(root, ['app.test'], nginx=nginx, reload=True)
    finally:
        waf.SYSTEMCTL = original
    assert call_log(tmp_path) == ['nginx -t', 'systemctl restart nginx']


def test_reload_failure_rolls_back(tmp_path):
    root = make_root(tmp_path)
    nginx = stub_command(tmp_path, 'nginx-ok', 'nginx -t')
    systemctl = stub_command(tmp_path, 'systemctl-fail', 'systemctl reload nginx', code=1)
    original = waf.SYSTEMCTL
    waf.SYSTEMCTL = str(systemctl)
    try:
        with pytest.raises(waf.VhostError):
            apply(root, ['app.test'], nginx=nginx, reload=True)
    finally:
        waf.SYSTEMCTL = original
    assert (root / 'sites-enabled/app.test.conf').read_text() == NODE_VHOST


def test_dry_run_writes_nothing(tmp_path):
    root = make_root(tmp_path)
    statuses = apply(root, ['app.test'], dry_run=True)
    assert statuses == {'app.test': 'changed'}
    assert (root / 'sites-enabled/app.test.conf').read_text() == NODE_VHOST
    assert not (root / 'modsecurity/site-modes.conf').exists()


# --- remove / status -------------------------------------------------------

def test_remove_strips_markers_and_is_idempotent(tmp_path):
    root = make_root(tmp_path)
    apply(root, ['app.test'])
    assert waf.remove_domains(root, root / 'modsecurity', ['app.test'],
                              nginx='/usr/bin/true', reload_nginx=False,
                              strict_owner=False) == {'app.test': 'removed'}
    assert (root / 'sites-enabled/app.test.conf').read_text() == NODE_VHOST
    assert waf.remove_domains(root, root / 'modsecurity', ['app.test'],
                              nginx='/usr/bin/true', reload_nginx=False,
                              strict_owner=False) == {'app.test': 'unchanged'}


def test_status_reports_global_and_site_modes(tmp_path):
    root = make_root(tmp_path)
    apply(root, ['app.test'])
    text = waf.status(root, root / 'modsecurity')
    assert 'global: detection' in text
    assert 'app.test enabled inherit' in text
    set_mode(root, domain='app.test', mode='active')
    payload = waf.status(root, root / 'modsecurity', as_json=True)
    import json
    data = json.loads(payload)
    assert data['mode'] == 'detection'
    assert data['sites'] == [{'domain': 'app.test', 'enabled': True, 'mode': 'active',
                              'configured': 'active'}]


def test_legacy_site_mode_is_migrated_to_the_shared_file(tmp_path):
    root = make_root(tmp_path)
    (root / 'modsecurity' / 'site-mode').mkdir()
    (root / 'modsecurity' / 'site-mode' / 'app.test.conf').write_text(
        'SecRule REQUEST_URI "@rx ^/" '
        '"id:900200,phase:1,pass,nolog,ctl:ruleEngine=On"\n')
    apply(root, ['app.test'])
    modes = (root / 'modsecurity/site-modes.conf').read_text()
    assert 'REQUEST_HEADERS:Host "@rx ^app\\.test$"' in modes
    assert 'ctl:ruleEngine=On' in modes


# --- mode changes ----------------------------------------------------------

def test_site_mode_uses_ctl_not_secruleengine(tmp_path):
    root = make_root(tmp_path)
    set_mode(root, domain='app.test', mode='active')
    text = (root / 'modsecurity/site-modes.conf').read_text()
    assert 'ctl:ruleEngine=On' in text
    assert 'REQUEST_HEADERS:Host "@rx ^app\\.test$"' in text
    assert 'SecRuleEngine' not in text
    assert (root / 'sites-enabled/app.test.conf').read_text().count('modsecurity on;') == 1


def test_site_disable_is_a_server_marker_not_a_rules_file(tmp_path):
    root = make_root(tmp_path)
    assert set_mode(root, domain='app.test', mode='off') == 'changed'
    text = (root / 'sites-enabled/app.test.conf').read_text()
    assert 'modsecurity off;' in text
    assert 'modsecurity_rules_file' not in text
    modes = (root / 'modsecurity/site-modes.conf').read_text()
    assert 'app' not in modes


def _site_status(root):
    import json
    return json.loads(waf.status(root, root / 'modsecurity', as_json=True))['sites'][0]


def test_reenabled_site_follows_the_global_mode_again(tmp_path):
    root = make_root(tmp_path)
    apply(root, ['app.test'])
    set_mode(root, mode='active')
    set_mode(root, domain='app.test', mode='off')
    assert _site_status(root)['mode'] == 'off'
    assert _site_status(root)['configured'] == 'inherit'
    assert set_mode(root, domain='app.test', mode='active') == 'changed'
    assert _site_status(root) == {'domain': 'app.test', 'enabled': True,
                                  'mode': 'inherit', 'configured': 'inherit'}


def test_disabling_keeps_the_own_mode_of_the_site(tmp_path):
    root = make_root(tmp_path)
    apply(root, ['app.test'])
    set_mode(root, mode='active')
    set_mode(root, domain='app.test', mode='detection')
    set_mode(root, domain='app.test', mode='off')
    assert _site_status(root)['configured'] == 'detection'
    set_mode(root, domain='app.test', mode='detection')
    assert _site_status(root)['mode'] == 'detection'


def test_site_mode_is_idempotent(tmp_path):
    root = make_root(tmp_path)
    assert set_mode(root, domain='app.test', mode='active') == 'changed'
    first = (root / 'modsecurity/site-modes.conf').read_text()
    assert set_mode(root, domain='app.test', mode='active') == 'unchanged'
    assert (root / 'modsecurity/site-modes.conf').read_text() == first


def test_global_mode_rewrites_only_the_managed_block(tmp_path):
    root = make_root(tmp_path)
    assert set_mode(root, mode='active') == 'changed'
    text = (root / 'modsecurity/main.conf').read_text()
    assert 'SecRuleEngine On' in text
    assert text.count(waf.MODE_BEGIN) == 1
    assert 'Include /usr/share/modsecurity-crs/crs-setup.conf' in text
    assert set_mode(root, mode='active') == 'unchanged'


def test_global_mode_rolls_back_when_nginx_rejects_it(tmp_path):
    root = make_root(tmp_path)
    failing = stub_command(tmp_path, 'nginx-fail', 'nginx -t', code=1)
    with pytest.raises(waf.VhostError):
        set_mode(root, mode='active', nginx=failing)
    assert (root / 'modsecurity/main.conf').read_text() == MAIN


def test_site_mode_rolls_back_when_nginx_rejects_it(tmp_path):
    root = make_root(tmp_path)
    apply(root, ['app.test'])
    original = (root / 'sites-enabled/app.test.conf').read_text()
    original_modes = (root / 'modsecurity/site-modes.conf').read_text()
    failing = stub_command(tmp_path, 'nginx-fail', 'nginx -t', code=1)
    with pytest.raises(waf.VhostError):
        set_mode(root, domain='app.test', mode='active', nginx=failing)
    assert (root / 'sites-enabled/app.test.conf').read_text() == original
    assert (root / 'modsecurity/site-modes.conf').read_text() == original_modes


def test_katman_dbadmin_block_is_not_a_foreign_directive(tmp_path):
    """The panel vhost carries `modsecurity off;` inside the dbadmin block
    (ops/cloudpanel-dbadmin); the WAF installer must keep running and leave it."""
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader(
        'dbadmin_for_waf', str(Path(__file__).resolve().parents[1] / 'ops' / 'cloudpanel-dbadmin'))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    dbadmin = importlib.util.module_from_spec(spec)
    loader.exec_module(dbadmin)
    panel = (Path(__file__).resolve().parent / 'fixtures' / 'panel-vhost.conf').read_text()
    vhost = dbadmin.render_panel_vhost(panel)
    root = make_root(tmp_path, {'panel.example.com.conf': vhost})
    apply(root, ['panel.example.com'])
    text = (root / 'sites-enabled/panel.example.com.conf').read_text()
    assert dbadmin.BLOCK_RE.search(text).group(0) == dbadmin.block_text()
    assert text.count(waf.WAF_BEGIN) == 1
    # a stray directive outside the owned block still fails closed
    stray = vhost.replace('  location ^~ /internal/', '  modsecurity off;\n  location ^~ /internal/', 1)
    assert stray != vhost
    root2 = make_root(tmp_path / 'b', {'panel.example.com.conf': stray})
    with pytest.raises(waf.VhostError):
        apply(root2, ['panel.example.com'])
