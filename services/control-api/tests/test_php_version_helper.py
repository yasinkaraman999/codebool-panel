"""Root helper: version switch orchestration, rollback and shared-include plan."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

HELPER_PATH = Path(__file__).resolve().parents[1] / 'php_hardening_helper.py'
spec = importlib.util.spec_from_file_location('php_hardening_helper_versions', HELPER_PATH)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)

SITE = '22222222-2222-2222-2222-222222222222'
USER = 'ks' + 'b' * 18
DOMAIN = 'switch.test'
PORT = 18042


class Entry:
    pw_dir = '/home/' + USER
    pw_uid = 1000
    pw_gid = 1000
    pw_name = USER


def record(version='8.4', previous='8.3', kind='php'):
    return {
        'id': SITE, 'domain': DOMAIN, 'kind': kind, 'profile': 'micro',
        'php_version': version, 'php_version_previous': previous,
        'max_children': 4, 'memory_limit_mb': 256, 'max_requests': 500,
        'max_execution_time': 60, 'request_terminate_timeout': 65,
        'upload_max_filesize_mb': 8, 'post_max_size_mb': 10, 'tasks_max': 32,
        'cpu_millis': 250, 'memory_max_mb': 512,
    }


@pytest.fixture
def tree(tmp_path, monkeypatch):
    root = tmp_path / 'php'
    for version in ('8.3', '8.4', '8.5'):
        pool = root / version / 'fpm' / 'pool.d'
        pool.mkdir(parents=True)
        (pool / 'default.conf').write_text('[www]\nlisten = 127.0.0.1:9000\n')
        (pool / 'global.conf').write_text('[global]\n')
        (root / version / 'fpm' / 'sites').mkdir()
        (root / version / 'fpm' / 'php-fpm.conf').write_text(
            '[global]\nerror_log = /var/log/php' + version + '-fpm.log\n'
            'include=' + str(pool) + '/*.conf\n')
    units = tmp_path / 'units'
    units.mkdir()
    nginx = tmp_path / 'nginx'
    nginx.mkdir()
    monkeypatch.setattr(helper, 'PHP_ROOT', root)
    monkeypatch.setattr(helper, 'UNIT_DIR', units)
    monkeypatch.setattr(helper, 'NGINX_SITES', nginx)
    monkeypatch.setattr(helper, 'trusted_file', lambda *a, **k: None)
    monkeypatch.setattr(helper, 'trusted_dir', lambda *a, **k: None)
    monkeypatch.setattr(helper, 'account', lambda user: Entry())
    monkeypatch.setattr(helper, 'vhost_root', lambda *a, **k: '/home/' + USER + '/htdocs/' + DOMAIN)
    monkeypatch.setattr(helper, 'is_active', lambda site: True)
    monkeypatch.setattr(helper, 'shared_active', lambda version: True)
    monkeypatch.setattr(helper, 'park_unused_versions', lambda: None)
    monkeypatch.setattr(helper, '_port_open', lambda port: True)
    monkeypatch.setattr(helper, 'verify_envelope', lambda *a, **k: None)
    monkeypatch.setattr(helper, 'verify_switch',
                        lambda domain, site, version: {'http': True, 'version': version + '.0',
                                                       'process_version': version})
    calls = []
    monkeypatch.setattr(helper, 'command', lambda args, timeout=60: calls.append(list(args)) or '')
    # Seed the old 8.3 site layout.
    old_pool = root / '8.3' / 'fpm' / 'pool.d' / (DOMAIN + '.conf')
    old_pool.write_text('[%s]\nlisten = 127.0.0.1:%d\nuser = %s\ngroup = %s\n'
                        % (DOMAIN, PORT, USER, USER))
    (root / '8.3' / 'fpm' / 'sites' / (SITE + '.conf')).write_text(
        '[global]\ninclude = /etc/php/8.3/fpm/pool.d/%s.conf\n' % DOMAIN)
    (units / helper.unit_name(SITE)).write_text(
        '[Service]\nExecStart=/usr/sbin/php-fpm8.3 --nodaemonize --fpm-config '
        '/etc/php/8.3/fpm/sites/' + SITE + '.conf\n')
    (units / helper.slice_name(SITE)).write_text('[Slice]\nMemoryMax=512M\n')
    (nginx / (DOMAIN + '.conf')).write_text(
        'server {\n  root /home/%s/htdocs/%s;\n  location ~ \\.php$ {\n'
        '    fastcgi_pass 127.0.0.1:%d;\n  }\n}\n' % (USER, DOMAIN, PORT))
    return {'root': root, 'units': units, 'nginx': nginx, 'calls': calls}


def test_supported_verbs_include_switch():
    assert 'switch-version' in helper.VERBS
    assert helper.VERBS == {'apply', 'show', 'storage', 'composer-status',
                            'cleanup', 'switch-version'}


def test_switch_moves_pool_master_and_unit(tree, monkeypatch):
    monkeypatch.setattr(helper, 'site_record', lambda site: record())
    result = helper.switch_version(SITE)
    assert result['from'] == '8.3' and result['to'] == '8.4'
    assert result['health']['process_version'] == '8.4'
    assert not (tree['root'] / '8.3' / 'fpm' / 'pool.d' / (DOMAIN + '.conf')).exists()
    new_pool = tree['root'] / '8.4' / 'fpm' / 'pool.d' / (DOMAIN + '.conf')
    assert new_pool.is_file() and '127.0.0.1:%d' % PORT in new_pool.read_text()
    master = tree['root'] / '8.4' / 'fpm' / 'sites' / (SITE + '.conf')
    assert 'php8.4-fpm-' + SITE + '.pid' in master.read_text()
    unit = (tree['units'] / helper.unit_name(SITE)).read_text()
    assert 'php-fpm8.4' in unit and 'php8.4' in unit
    vhost = (tree['nginx'] / (DOMAIN + '.conf')).read_text()
    assert 'fastcgi_pass 127.0.0.1:%d;' % PORT in vhost
    # The switch keeps (re)installs the webshell guard ahead of the PHP handler.
    assert vhost.count('katman-php-guard begin') == 1
    assert vhost.index('katman-php-guard begin') < vhost.index('location ~ \\.php$')
    commands = [' '.join(item) for item in tree['calls']]
    assert any('php-fpm8.4 -t' in item for item in commands)
    assert any('restart ' + helper.unit_name(SITE) in item for item in commands)
    # No other site unit is restarted.
    restarts = [item for item in commands if 'restart' in item]
    assert restarts == [' '.join([helper.SYSTEMD, 'restart', helper.unit_name(SITE)])]


def test_switch_expands_shared_glob_and_excludes_managed_pool(tree, monkeypatch):
    monkeypatch.setattr(helper, 'site_record', lambda site: record())
    helper.switch_version(SITE)
    shared = (tree['root'] / '8.4' / 'fpm' / 'php-fpm.conf').read_text()
    assert 'pool.d/*.conf' not in shared
    assert DOMAIN + '.conf' not in shared
    assert 'default.conf' in shared and 'global.conf' in shared


def test_switch_restores_every_file_on_health_failure(tree, monkeypatch):
    monkeypatch.setattr(helper, 'site_record', lambda site: record())

    def broken(domain, site, version):
        raise helper.Failure('health failed')

    monkeypatch.setattr(helper, 'verify_switch', broken)
    with pytest.raises(helper.Failure):
        helper.switch_version(SITE)
    old_pool = tree['root'] / '8.3' / 'fpm' / 'pool.d' / (DOMAIN + '.conf')
    assert old_pool.is_file() and 'listen = 127.0.0.1:%d' % PORT in old_pool.read_text()
    assert not (tree['root'] / '8.4' / 'fpm' / 'pool.d' / (DOMAIN + '.conf')).exists()
    assert 'php-fpm8.3' in (tree['units'] / helper.unit_name(SITE)).read_text()
    assert 'fastcgi_pass 127.0.0.1:%d;' % PORT in (
        tree['nginx'] / (DOMAIN + '.conf')).read_text()


def test_switch_rejects_uninstalled_target(tree, monkeypatch):
    monkeypatch.setattr(helper, 'site_record', lambda site: record(version='8.6'))
    with pytest.raises(helper.NotFound):
        helper.switch_version(SITE)


def test_switch_rejects_non_php_site(tree, monkeypatch):
    monkeypatch.setattr(helper, 'site_record', lambda site: record(kind='node'))
    with pytest.raises(helper.Failure):
        helper.switch_version(SITE)


def test_switch_rejects_ambiguous_pool(tree, monkeypatch):
    monkeypatch.setattr(helper, 'site_record', lambda site: record())
    second = tree['root'] / '8.4' / 'fpm' / 'pool.d' / (DOMAIN + '.conf')
    second.write_text('[x]\nlisten = 127.0.0.1:%d\n' % PORT)
    with pytest.raises(helper.Failure):
        helper.switch_version(SITE)


def test_switch_requires_a_fastcgi_upstream(tree, monkeypatch):
    monkeypatch.setattr(helper, 'site_record', lambda site: record())
    (tree['nginx'] / (DOMAIN + '.conf')).write_text('server { listen 80; }\n')
    with pytest.raises(helper.Failure):
        helper.switch_version(SITE)


def test_shared_plan_noop_when_already_explicit(tree):
    layout = helper.php_layout('8.3')
    (layout['master_conf']).write_text(
        '[global]\ninclude=' + str(layout['pool_dir'] / 'default.conf') + '\n')
    plan = helper._shared_plan(layout, {DOMAIN + '.conf'})
    assert plan['changed'] is False


def test_shared_plan_drops_explicit_managed_include(tree):
    layout = helper.php_layout('8.3')
    path = layout['master_conf']
    path.write_text('[global]\ninclude=' + str(layout['pool_dir'] / 'default.conf') + '\n'
                    'include=' + str(layout['pool_dir'] / (DOMAIN + '.conf')) + '\n')
    plan = helper._shared_plan(layout, {DOMAIN + '.conf'})
    assert plan['changed'] is True
    assert DOMAIN + '.conf' not in plan['updated']
    assert 'default.conf' in plan['updated']


def test_find_pools_across_versions(tree):
    second = tree['root'] / '8.5' / 'fpm' / 'pool.d' / (DOMAIN + '.conf')
    second.write_text('[x]\nlisten = 127.0.0.1:%d\n' % PORT)
    found = helper.find_pools(DOMAIN)
    assert [version for version, _ in found] == ['8.3', '8.5']


def test_cleanup_removes_master_from_every_version(tree):
    for version in ('8.3', '8.4'):
        (tree['root'] / version / 'fpm' / 'sites' / (SITE + '.conf')).write_text('x')
    (tree['units'] / helper.unit_name(SITE)).write_text('x')
    (tree['units'] / helper.slice_name(SITE)).write_text('x')
    result = helper.cleanup(SITE)
    assert result['status'] == 'ok'
    assert not (tree['root'] / '8.3' / 'fpm' / 'sites' / (SITE + '.conf')).exists()
    assert not (tree['root'] / '8.4' / 'fpm' / 'sites' / (SITE + '.conf')).exists()
    assert result['removed']


def test_cleanup_stops_and_reverts_the_slice(tree):
    # set-property --runtime drop-ins outlive the slice file; revert removes them.
    helper.cleanup(SITE)
    slice_unit = helper.slice_name(SITE)
    calls = tree['calls']
    assert [helper.SYSTEMD, 'stop', slice_unit] in calls
    assert [helper.SYSTEMD, 'revert', slice_unit] in calls
    assert calls.index([helper.SYSTEMD, 'stop', helper.unit_name(SITE)]) \
        < calls.index([helper.SYSTEMD, 'stop', slice_unit])
    assert calls[-1] == [helper.SYSTEMD, 'daemon-reload']


def test_verify_switch_requires_http_200(monkeypatch):
    monkeypatch.setattr(helper, '_http_ok', lambda domain: False)
    with pytest.raises(helper.Failure):
        helper.verify_switch(DOMAIN, SITE, '8.4')


def test_verify_switch_checks_process_binary(monkeypatch):
    monkeypatch.setattr(helper, '_http_ok', lambda domain: True)
    monkeypatch.setattr(helper, '_unit_main_version', lambda unit: '8.3')
    with pytest.raises(helper.Failure):
        helper.verify_switch(DOMAIN, SITE, '8.4')


def test_verify_switch_checks_cli_probe(monkeypatch):
    monkeypatch.setattr(helper, '_http_ok', lambda domain: True)
    monkeypatch.setattr(helper, '_unit_main_version', lambda unit: '8.4')
    monkeypatch.setattr(helper, 'command', lambda args, timeout=15: '8.4.27\n')
    health = helper.verify_switch(DOMAIN, SITE, '8.4')
    assert health == {'http': True, 'version': '8.4.27', 'process_version': '8.4'}
