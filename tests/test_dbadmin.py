"""Database web UI service (ops/cloudpanel-dbadmin): config, FPM, nginx host."""
from __future__ import annotations

import re
import importlib.machinery
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load():
    loader = importlib.machinery.SourceFileLoader('dbadmin_test', str(ROOT / 'ops' / 'cloudpanel-dbadmin'))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


da = load()


def test_fpm_pool_is_loopback_confined_and_hardened():
    text = da.fpm_config()
    assert 'listen = 127.0.0.1:18090' in text and 'listen.allowed_clients = 127.0.0.1' in text
    assert 'open_basedir] = /opt/katman-dbadmin:/var/lib/katman-dbadmin' in text
    assert 'shell_exec' in text and 'proc_open' in text
    assert 'session.cookie_secure] = 1' in text and 'display_errors] = off' in text
    unit = da.unit_text('/usr/sbin/php-fpm8.4')
    assert 'User=katman-dbadmin' in unit and 'NoNewPrivileges=yes' in unit
    assert 'ProtectSystem=strict' in unit and 'MemoryMax=512M' in unit


PANEL = (ROOT / 'tests' / 'fixtures' / 'panel-vhost.conf').read_text()


def test_mail_name_vhosts_are_not_taken_for_the_panel(tmp_path, monkeypatch):
    monkeypatch.setattr(da, 'VHOST_DIR', tmp_path)
    (tmp_path / 'cp1.example.com.conf').write_text(PANEL)
    (tmp_path / 'cloudpanel-mailnames-example.com.conf').write_text(PANEL)
    (tmp_path / 'cloudpanel-webmail-example.com.conf').write_text(PANEL)
    assert da.find_panel_vhost() == ('cp1.example.com', tmp_path / 'cp1.example.com.conf')
    (tmp_path / 'other.example.com.conf').write_text(PANEL)   # a real second one still stops it
    with pytest.raises(da.Failure):
        da.find_panel_vhost()


def test_panel_location_goes_into_the_panel_tls_block_only():
    out = da.render_panel_vhost(PANEL)
    spans = da.server_spans(out)
    assert len(spans) == 1
    body = out[spans[0][0]:spans[0][1]]
    assert 'BEGIN KATMAN DBADMIN' in body and 'proxy_pass http://127.0.0.1:18080' in body
    block = da.BLOCK_RE.search(out).group(0)
    assert 'location ^~ /dbadmin/ {' in block and 'alias /opt/katman-dbadmin/phpmyadmin/;' in block
    assert 'fastcgi_param SCRIPT_FILENAME /opt/katman-dbadmin/phpmyadmin/$1;' in block
    assert 'fastcgi_pass 127.0.0.1:18090;' in block and 'modsecurity off;' in block
    # only the reviewed entry scripts reach PHP; internals and other PHP are 404
    entry = re.search(r'location ~ \^/dbadmin/\((.+)\)\$ \{', block).group(1)
    assert sorted(entry.replace('\\', '').split('|')) == sorted(da.ENTRY_SCRIPTS)
    assert '(?:libraries|templates|vendor|sql|locale|setup|examples|test)/ { return 404; }' in block
    assert 'location ~ \\.(?:php|inc|twig|lock|json|md|sh|dist|yml|neon)$ { return 404; }' in block
    # the panel's own guard and WAF stay as they were
    assert 'location ^~ /internal/ { return 404; }' in out and 'modsecurity on;' in out
    assert da.render_panel_vhost(out) == out                  # idempotent
    assert da.render_panel_vhost(out, enabled=False) == PANEL  # removal restores


def test_a_vhost_without_the_panel_upstream_is_refused():
    site = (ROOT / 'tests' / 'fixtures' / 'web-rules-vhost.conf').read_text()
    with pytest.raises(da.Failure):
        da.render_panel_vhost(site)


def test_release_lock_is_pinned_to_the_official_host(tmp_path):
    lock = da.read_lock(ROOT / 'ops' / 'dbadmin' / 'phpmyadmin.lock')
    assert lock['version'] == '5.2.3' and len(lock['sha256']) == 64
    assert lock['url'].startswith('https://files.phpmyadmin.net/phpMyAdmin/5.2.3/')
    bad = tmp_path / 'lock'
    bad.write_text('version=5.2.3\nurl=https://evil.example/pma.tar.xz\nsha256=' + 'a' * 64 + '\n')
    with pytest.raises(da.Failure):
        da.read_lock(bad)


def test_pma_config_is_signon_only_on_the_local_socket():
    text = (ROOT / 'ops' / 'dbadmin' / 'config.inc.php').read_text()
    for line in ("$cfg['Servers'][$i]['auth_type'] = 'signon';",
                 "$cfg['Servers'][$i]['SignonURL'] = '/dbadmin/katman-signon.php';",
                 "$cfg['Servers'][$i]['host'] = 'localhost';",
                 "$cfg['Servers'][$i]['AllowRoot'] = false;",
                 "$cfg['Servers'][$i]['AllowNoPassword'] = false;",
                 "$cfg['VersionCheck'] = false;", "$cfg['SendErrorReports'] = 'never';"):
        assert line in text, line
    assert "'path' => '/dbadmin/'" in text and "'secure' => true" in text


def test_signon_only_trusts_a_redeemed_token():
    text = (ROOT / 'ops' / 'dbadmin' / 'katman-signon.php').read_text()
    assert "const KATMAN_REDEEM = 'http://127.0.0.1:18080/internal/dbadmin/redeem';" in text
    assert "session_name('KatmanSignon');" in text and 'session_regenerate_id(true);' in text
    assert 'PMA_single_signon_host' not in text   # the server stays config.inc.php's localhost
    assert "preg_match(KATMAN_USER_RE, $data['username'])" in text
