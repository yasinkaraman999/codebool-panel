"""Default/demo pool reconcile: drift detection, idempotency and guard rails.

The policy module is pure; the root helper is loaded from the reviewed tree and
exercised against a temporary /etc-like layout, so the tests never need root,
php-fpm or systemd.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
CORE_FILE = ROOT / 'services/control-api/php_hardening_core.py'
HELPER_FILE = ROOT / 'services/control-api/php_hardening_helper.py'

LEGACY_DEFAULT_POOL = """[default]
listen = 127.0.0.1:18000
user = www-data
group = www-data
listen.allowed_clients = 127.0.0.1
pm = ondemand
pm.max_children = 250
pm.process_idle_timeout = 10s
pm.max_requests = 100
listen.backlog = 65535
pm.status_path = /status
request_terminate_timeout = 7200s
rlimit_files = 131072
rlimit_core = unlimited
catch_workers_output = yes
"""

LEGACY_DEMO_POOL = """[php.demo.test]
listen = 127.0.0.1:18001
user = demophp
group = demophp
listen.allowed_clients = 127.0.0.1
pm = ondemand
pm.max_children = 2
pm.process_idle_timeout = 10s
pm.max_requests = 100
listen.backlog = 65535
pm.status_path = /status
request_terminate_timeout = 7200s
rlimit_files = 131072
rlimit_core = unlimited
catch_workers_output = yes
php_admin_value[memory_limit] = 64M
"""

DEMO_VHOST = """server {
  listen 127.0.0.1:8080;
  server_name php.demo.test;
  root /home/demophp/htdocs/php.demo.test;

  location ~ \\.php$ {
    include fastcgi_params;
    fastcgi_pass 127.0.0.1:18001;
    fastcgi_param PHP_VALUE "
error_log=/home/demophp/logs/php/error.log;
memory_limit=512M;";
  }
}
"""


def load_core():
    spec = importlib.util.spec_from_file_location('php_hardening_core_reconcile', CORE_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_helper():
    spec = importlib.util.spec_from_file_location('php_hardening_helper_reconcile', HELPER_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


core = load_core()


def build_tree(tmp_path):
    """Temporary /etc layout with stock default + legacy demo + vhost."""
    pool_dir = tmp_path / 'etc/php/8.3/fpm/pool.d'
    pool_dir.mkdir(parents=True)
    (pool_dir / 'global.conf').write_text('[global]\nrlimit_core = 0\n')
    (pool_dir / 'default.conf').write_text(LEGACY_DEFAULT_POOL)
    (pool_dir / 'php.demo.test.conf').write_text(LEGACY_DEMO_POOL)
    sites = tmp_path / 'nginx/sites-enabled'
    sites.mkdir(parents=True)
    (sites / 'php.demo.test.conf').write_text(DEMO_VHOST)
    masters = tmp_path / 'masters'
    masters.mkdir()
    return pool_dir, sites, masters


def wire_helper(tmp_path, pool_dir, sites, masters):
    helper = load_helper()
    home = tmp_path / 'home/demophp'
    home.mkdir(parents=True)
    helper.PHP_ROOT = tmp_path / 'etc/php'
    helper.MASTER_DIR = masters
    helper.NGINX_SITES = sites
    helper.SYSTEMD_UNIT_DIR = tmp_path / 'systemd'
    helper._site_domains = lambda: set()
    helper.account = lambda user: SimpleNamespace(
        pw_dir=str(home), pw_uid=0, pw_gid=0)
    return helper


def test_default_pool_is_migrated_to_micro_with_full_hardening():
    text = core.render_default_pool('8.3', 18000)
    assert 'pm.max_children = 4' in text
    assert 'php_admin_value[memory_limit] = 256M' in text
    assert 'php_admin_value[max_execution_time] = 60' in text
    assert 'request_terminate_timeout = 65s' in text
    assert 'php_admin_value[opcache.memory_consumption] = 128' in text
    assert 'php_admin_value[opcache.max_accelerated_files] = 20000' in text
    assert 'php_admin_value[open_basedir] = /var/www/html' in text
    assert 'php_admin_value[allow_url_fopen] = Off' in text
    assert 'exec,shell_exec,system' in text
    assert 'php_admin_value[session.cookie_httponly] = 1' in text
    assert 'pm.max_children = 250' not in text
    assert 'request_terminate_timeout = 7200s' not in text


def test_demo_pool_keeps_account_and_exact_open_basedir():
    text = core.render_demo_pool('php.demo.test', 'demophp', '8.3', 18001,
                                 '/home/demophp/htdocs/php.demo.test',
                                 '/home/demophp')
    assert text.startswith('; Managed by cloudpanel-php-hardening')
    assert '[php.demo.test]' in text
    assert 'listen = 127.0.0.1:18001' in text
    assert 'user = demophp' in text and 'group = demophp' in text
    assert ('php_admin_value[open_basedir] = '
            '/home/demophp/htdocs/php.demo.test:/home/demophp/storage') in text
    assert 'php_admin_value[session.save_path] = /home/demophp/storage/sessions' in text
    assert 'php_admin_value[sys_temp_dir] = /home/demophp/storage/tmp' in text
    assert 'php_admin_value[error_log] = /home/demophp/logs/php/error.log' in text
    assert 'slice' not in text.lower()


def test_session_samesite_only_on_supported_versions():
    assert 'session.cookie_samesite' in core.render_default_pool('8.3', 18000)
    assert 'session.cookie_samesite' not in core.render_default_pool('7.2', 12000)


def test_rendering_is_deterministic():
    first = core.render_default_pool('8.3', 18000)
    second = core.render_default_pool('8.3', 18000)
    assert first == second
    assert core.diff_pool(first, second) == []


def test_pool_drift_reports_changed_missing_and_extra_directives():
    expected = core.render_default_pool('8.3', 18000)
    drifted = expected.replace('pm.max_children = 4', 'pm.max_children = 250')
    drifted = drifted.replace('php_admin_value[open_basedir] = /var/www/html:/var/lib/php/sessions:/tmp\n', '')
    drifted += 'php_admin_value[memory_limit] = 64M\n'
    changes = core.diff_pool(expected, drifted)
    keys = {item['key'] for item in changes}
    assert 'pm.max_children' in keys
    assert 'php_admin_value[open_basedir]' in keys
    assert 'php_admin_value[memory_limit]' in keys
    by_key = {item['key']: item for item in changes}
    assert by_key['pm.max_children']['expected'] == '4'
    assert by_key['pm.max_children']['actual'] == '250'
    assert by_key['php_admin_value[open_basedir]']['actual'] is None
    assert by_key['php_admin_value[memory_limit]']['actual'] == '64M'


def test_pool_diff_detects_section_drift():
    changes = core.diff_pool('[default]\npm.max_children = 4\n',
                             '[other]\npm.max_children = 4\n')
    assert changes == [{'key': 'section', 'expected': 'default', 'actual': 'other'}]


def test_vhost_php_value_drift_and_strip_are_idempotent():
    assert core.vhost_php_value_present(DEMO_VHOST)
    stripped = core.strip_vhost_php_value(DEMO_VHOST)
    assert 'PHP_VALUE' not in stripped
    assert 'fastcgi_pass 127.0.0.1:18001;' in stripped
    assert 'include fastcgi_params;' in stripped
    assert core.strip_vhost_php_value(stripped) == stripped
    assert not core.vhost_php_value_present(stripped)
    assert core.vhost_fastcgi_ports(DEMO_VHOST) == [18001]


def test_legacy_plan_detects_pool_and_vhost_drift(tmp_path):
    pool_dir, sites, masters = build_tree(tmp_path)
    helper = wire_helper(tmp_path, pool_dir, sites, masters)

    report, writes, vhosts, errors = helper._legacy_plan(all_scope=True)
    assert errors == []
    kinds = [item['kind'] for item in report]
    assert kinds.count('default-pool') == 1
    assert kinds.count('legacy-pool') == 1
    assert kinds.count('legacy-vhost') == 1
    assert len(writes) == 2
    assert [domain for _, domain in vhosts] == ['php.demo.test']
    default_change = next(item for item in report if item['kind'] == 'default-pool')
    changed_keys = {change['key'] for change in default_change['changes']}
    assert 'pm.max_children' in changed_keys
    assert 'request_terminate_timeout' in changed_keys
    assert 'php_admin_value[open_basedir]' in changed_keys


def test_reconcile_plan_is_empty_after_convergence(tmp_path):
    pool_dir, sites, masters = build_tree(tmp_path)
    helper = wire_helper(tmp_path, pool_dir, sites, masters)

    _, writes, _, _ = helper._legacy_plan(all_scope=True)
    expected = {item[1]: item[2] for item in writes}
    for path, text in expected.items():
        path.write_text(text)
    vhost = sites / 'php.demo.test.conf'
    vhost.write_text(core.ensure_vhost_guard(core.strip_vhost_php_value(vhost.read_text())))

    report, writes, vhosts, errors = helper._legacy_plan(all_scope=True)
    assert report == [] and writes == [] and vhosts == [] and errors == []

    # A second plan on the same tree is a no-op: the apply step is idempotent.
    report, writes, vhosts, _ = helper._legacy_plan(all_scope=True)
    assert report == [] and writes == [] and vhosts == []


def test_managed_pool_is_never_treated_as_legacy(tmp_path):
    pool_dir, sites, masters = build_tree(tmp_path)
    helper = wire_helper(tmp_path, pool_dir, sites, masters)
    helper._site_domains = lambda: {'php.demo.test'}

    report, writes, vhosts, errors = helper._legacy_plan(all_scope=True)
    assert errors == []
    assert [item['kind'] for item in report] == ['default-pool']
    assert len(writes) == 1 and writes[0][1].name == 'default.conf'


def test_missing_database_only_touches_default_pool(tmp_path):
    pool_dir, sites, masters = build_tree(tmp_path)
    helper = wire_helper(tmp_path, pool_dir, sites, masters)

    def broken():
        raise helper.Failure('database down')

    helper._site_domains = broken
    report, writes, vhosts, errors = helper._legacy_plan(all_scope=True)
    assert [item['kind'] for item in report] == ['default-pool']
    assert len(writes) == 1 and writes[0][1].name == 'default.conf'
    assert errors and 'database' in errors[0]


def test_service_envelope_dropin_drift(tmp_path):
    helper = load_helper()
    helper.SYSTEMD_UNIT_DIR = tmp_path
    report, writes = helper._envelope_plan()
    expected_versions = [item['version'] for item in report]
    assert '8.3' in expected_versions or report == []
    dropin = tmp_path / 'php8.3-fpm.service.d/50-cloudpanel-hardening.conf'
    dropin.parent.mkdir(parents=True)
    dropin.write_text(core.render_service_dropin('8.3'))
    report, writes = helper._envelope_plan()
    assert all(item['version'] != '8.3' or item['dropin'] != str(dropin)
               for item in report)


def test_helper_keeps_exact_argv_and_reconcile_flags():
    text = HELPER_FILE.read_text()
    assert "if os.geteuid() != 0" in text
    assert "if len(argv) != 2 or argv[0] not in VERBS" in text
    assert "RECONCILE_FLAGS = {'--all', '--dry-run', '--apply'}" in text
    assert "flags - RECONCILE_FLAGS" in text
    assert "dry_run='--dry-run' in flags" in text
    assert "all_scope='--all' in flags" in text
    assert 'shell=True' not in text


def test_apply_is_idempotent_and_reloads_only_touched_versions():
    text = HELPER_FILE.read_text()
    assert 'def _drifted_files(desired):' in text
    assert "'changed': False" in text
    assert "'changed': True" in text
    assert 'touched.setdefault(version, []).append(path)' in text
    assert 'for version in sorted(touched, key=core.version_key):' in text
    assert 'reloaded.append(version)' in text


def test_reconcile_dry_run_is_read_only():
    text = HELPER_FILE.read_text()
    dry_run_block = text.split('if dry_run:', 1)[1].split('try:', 1)[0]
    assert 'remove_orphans' not in dry_run_block
    assert '_write(' not in dry_run_block
    assert 'reload' not in dry_run_block


def test_backup_and_rollback_are_wired():
    text = HELPER_FILE.read_text()
    assert "BACKUP_ROOT = Path('/var/backups/cloudpanel-php-hardening')" in text
    assert 'def backup_config(path, tag):' in text
    assert 'os.chmod(target, 0o600)' in text
    assert 'originals[path] = (path.read_text(), stat.S_IMODE(info.st_mode))' in text
    assert 'fpm_test(version)' in text
    assert '_write(path, text, mode)' in text


def test_legacy_vhost_without_guard_is_reported_and_fixed(tmp_path):
    pool_dir, sites, masters = build_tree(tmp_path)
    helper = wire_helper(tmp_path, pool_dir, sites, masters)
    vhost = sites / 'php.demo.test.conf'
    vhost.write_text(core.strip_vhost_php_value(vhost.read_text()))  # PHP_VALUE gone, no guard

    report, _, vhosts, _ = helper._legacy_plan(all_scope=True)
    entry = [item for item in report if item['kind'] == 'legacy-vhost'][0]
    assert [change['key'] for change in entry['changes']] == ['katman-php-guard']
    assert vhosts == [(vhost, 'php.demo.test')]

    calls = []
    helper.command = lambda args, timeout=60: calls.append(list(args)) or ''
    helper.backup_config = lambda path, tag: None
    assert helper._fix_vhost(vhost, 'php.demo.test') is True
    text = vhost.read_text()
    assert core.vhost_guard_current(text)
    assert text.index('katman-php-guard begin') < text.index('location ~ \\.php$')
    assert [helper.NGINX, '-t'] in calls
    assert helper._fix_vhost(vhost, 'php.demo.test') is False  # idempotent


def test_vhost_guard_is_restored_when_nginx_rejects_it(tmp_path):
    pool_dir, sites, masters = build_tree(tmp_path)
    helper = wire_helper(tmp_path, pool_dir, sites, masters)
    vhost = sites / 'php.demo.test.conf'
    original = vhost.read_text()

    def command(args, timeout=60):
        if args[-1] == '-t':
            raise helper.Failure('nginx: [emerg] test')
        return ''
    helper.command = command
    helper.trusted_file = lambda path: None
    import pytest
    with pytest.raises(helper.Failure):
        helper.strip_vhost_php_value(vhost)
    assert vhost.read_text() == original
