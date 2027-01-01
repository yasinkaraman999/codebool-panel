"""Pure M1 policy: profiles, pool/slice rendering and override validation."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1]))

from php_hardening_core import (  # noqa: E402
    DISABLED_FUNCTIONS, PROFILES, cpu_percent, defaults_for, parse_listen,
    parse_vhost_root, render_master, render_pool, render_slice, render_unit,
    settings_from_row, site_user, validate_override,
)

SITE = '00000000-0000-4000-8000-000000000001'
DOMAIN = 'app.test'
USER = site_user(SITE)


def test_profile_limits_match_m1():
    assert PROFILES['micro']['max_children'] == 4
    assert PROFILES['small']['max_children'] == 8
    assert PROFILES['micro']['memory_limit_mb'] == 256
    assert PROFILES['small']['memory_limit_mb'] == 512
    assert PROFILES['micro']['max_execution_time'] == 60
    assert PROFILES['micro']['request_terminate_timeout'] == 65
    assert PROFILES['micro']['max_requests'] == 500
    assert PROFILES['micro']['tasks_max'] == 32 and PROFILES['small']['tasks_max'] == 64
    assert PROFILES['micro']['cpu_millis'] == 250 and PROFILES['small']['cpu_millis'] == 500


def test_site_user_matches_helper_contract():
    assert USER == 'ks000000000000400080'
    assert len(USER) == 20


def test_pool_has_hardening_and_exact_open_basedir():
    text = render_pool(DOMAIN, USER, 18001, f'/opt/cloudpanel-releases/{SITE}/r1',
                       f'/home/{USER}', defaults_for('micro'))
    assert 'pm.max_children = 4' in text
    assert 'pm.max_requests = 500' in text
    assert 'php_admin_value[memory_limit] = 256M' in text
    assert 'php_admin_value[max_execution_time] = 60' in text
    assert 'request_terminate_timeout = 65s' in text
    assert 'php_admin_value[allow_url_fopen] = Off' in text
    assert 'php_admin_value[display_errors] = Off' in text
    assert 'php_admin_value[opcache.memory_consumption] = 128' in text
    assert 'php_admin_value[opcache.max_accelerated_files] = 20000' in text
    basedir = [line for line in text.splitlines() if 'open_basedir' in line][0]
    assert basedir.endswith(
        f"= /opt/cloudpanel-releases/{SITE}/r1:/home/{USER}/storage")
    assert 'session.cookie_httponly] = 1' in text
    assert 'session.cookie_secure] = 1' in text
    assert 'session.cookie_samesite] = Lax' in text
    assert f'session.save_path] = /home/{USER}/storage/sessions' in text


def test_disable_functions_cover_the_acceptance_set():
    required = {'exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen',
                'pcntl_exec', 'pcntl_fork', 'dl', 'curl_exec', 'curl_multi_exec',
                'show_source'}
    assert required <= set(DISABLED_FUNCTIONS)
    # putenv + mail()/error_log(...,1) is the LD_PRELOAD bypass of this list.
    assert 'putenv' in DISABLED_FUNCTIONS


def _pool_lines():
    text = render_pool(DOMAIN, USER, 18001, f'/opt/cloudpanel-releases/{SITE}/r1',
                       f'/home/{USER}', defaults_for('micro'))
    return text.splitlines()


def test_pool_pins_executable_extension_to_php():
    lines = _pool_lines()
    assert 'security.limit_extensions = .php' in lines
    assert not any('.phar' in line for line in lines if 'limit_extensions' in line)


def test_pool_locks_user_ini_prepend_and_append():
    lines = _pool_lines()
    # php_admin_value cannot be overridden by a planted .user.ini
    assert 'php_admin_value[auto_prepend_file] = none' in lines
    assert 'php_admin_value[auto_append_file] = none' in lines
    assert not any(line.startswith('php_value[auto_') for line in lines)


def test_pool_traces_mail_to_the_sending_script():
    lines = _pool_lines()
    assert 'php_admin_flag[mail.add_x_header] = on' in lines
    assert f'php_admin_value[mail.log] = /home/{USER}/logs/php/mail.log' in lines


def test_service_pools_share_the_webshell_guards():
    from php_hardening_core import render_default_pool, render_demo_pool
    default = render_default_pool('8.3', 18000).splitlines()
    assert 'security.limit_extensions = .php' in default
    assert 'php_admin_value[auto_prepend_file] = none' in default
    # www-data cannot write /var/log: no mail.log for the stock pool
    assert not any('mail.log' in line for line in default)
    demo = render_demo_pool('php.demo.test', 'demophp', '8.3', 18001,
                            '/home/demophp/htdocs/php.demo.test', '/home/demophp').splitlines()
    assert 'php_admin_value[mail.log] = /home/demophp/logs/php/mail.log' in demo
    assert 'php_admin_value[disable_functions] = ' + ','.join(DISABLED_FUNCTIONS) in demo


def test_master_slice_and_unit_are_one_private_pool():
    master = render_master(DOMAIN, USER, SITE)
    assert f'include = /etc/php/8.3/fpm/pool.d/{DOMAIN}.conf' in master
    assert 'daemonize = no' in master
    slice_text = render_slice(SITE, DOMAIN, defaults_for('small'))
    assert 'MemoryMax=1024M' in slice_text
    assert 'CPUQuota=50%' in slice_text
    assert 'TasksMax=64' in slice_text
    unit = render_unit(SITE, DOMAIN)
    assert 'Slice=cloudpanel-' + USER + '.slice' in unit
    assert f'--fpm-config /etc/php/8.3/fpm/sites/{SITE}.conf' in unit
    assert 'Type=notify' in unit


def test_cpu_percent_from_millicpu():
    assert cpu_percent(250) == '25%'
    assert cpu_percent(500) == '50%'
    assert cpu_percent(1000) == '100%'


def test_override_merges_and_rejects_out_of_bounds():
    current = defaults_for('micro')
    merged = validate_override('micro', current, {'max_children': 6, 'composer_scripts': True})
    assert merged['max_children'] == 6 and merged['composer_scripts'] is True
    with pytest.raises(ValueError):
        validate_override('micro', current, {'cpu_millis': 5000})
    with pytest.raises(ValueError):
        validate_override('micro', current, {'unknown': 1})
    with pytest.raises(ValueError):
        validate_override('micro', current, {'request_terminate_timeout': 10})
    with pytest.raises(ValueError):
        validate_override('micro', current, {'post_max_size_mb': 1, 'upload_max_filesize_mb': 8})
    with pytest.raises(ValueError):
        validate_override('micro', current, {'memory_max_mb': 128, 'memory_limit_mb': 512})


def test_settings_from_row_defaults_and_overrides():
    assert settings_from_row('micro')['memory_limit_mb'] == 256
    row = {'memory_limit_mb': 384, 'max_children': 5, 'composer_scripts': True}
    merged = settings_from_row('micro', row)
    assert merged['memory_limit_mb'] == 384
    assert merged['max_children'] == 5
    assert merged['composer_scripts'] is True
    assert merged['tasks_max'] == 32


def test_vhost_root_and_port_parsers():
    assert parse_vhost_root('server { root /opt/cloudpanel-releases/x/r1; }') == \
        '/opt/cloudpanel-releases/x/r1'
    with pytest.raises(ValueError):
        parse_vhost_root('server { root /a; } server { root /b; }')
    assert parse_listen('[app.test]\nlisten = 127.0.0.1:18042\n') == 18042
    with pytest.raises(ValueError):
        parse_listen('[app.test]\nlisten = /run/php/app.sock\n')


def test_helper_uses_the_same_policy_module():
    location = Path(__file__).parents[1] / 'php_hardening_helper.py'
    assert location.is_file()
    spec = importlib.util.spec_from_file_location('php_hardening_helper_probe', location)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.core.PROFILES == PROFILES
    assert set(module.VERBS) == {'apply', 'show', 'storage', 'composer-status', 'cleanup', 'switch-version'}


def test_release_health_path_accepts_php_index():
    from uuid import uuid4
    from release_api import DeploymentRequest, option_error
    payload = {
        'request_id': str(uuid4()), 'source': 'zip', 'repository': None,
        'branch': 'main', 'build': False, 'install': False,
        'start': 'server', 'health_path': '/index.php',
    }
    model = DeploymentRequest.model_validate_json(__import__('json').dumps(payload))
    config = model.model_dump(mode='json')
    config.pop('request_id')
    config.pop('source')
    assert option_error('php', config) is None


# --- nginx webshell guard -------------------------------------------------
import re as _re  # noqa: E402

from php_hardening_core import (  # noqa: E402
    GUARD_LINES, ensure_vhost_guard, strip_vhost_guard, vhost_guard_current,
)

CP_VHOST = """server {
  listen 80;
  listen 443 ssl http2;
  server_name app.test www.app.test;
  root /home/ks000000000000400080/htdocs/app.test;

  location ~ /.well-known {
    auth_basic off;
    allow all;
  }

  location ~ \\.php$ {
    include fastcgi_params;
    fastcgi_pass 127.0.0.1:18001;
  }
}
"""


def _deny_patterns():
    found = []
    for line in GUARD_LINES:
        match = _re.match(r'location (~\*?) (\S+) \{ deny all; \}$', line)
        if match:
            flags = _re.I if match.group(1) == '~*' else 0
            found.append(_re.compile(match.group(2), flags))
    return found


def _denied(uri):
    return any(pattern.search(uri) for pattern in _deny_patterns())


@pytest.mark.parametrize('uri', [
    '/wp-content/uploads/2026/11/shell.php',
    '/uploads/logo.jpg/x.php',            # path-info trick
    '/upload/a.PHP',
    '/cache/x.php', '/tmp/x.php', '/temp/x.php',
    '/uploads/x.phtml', '/x.phar', '/lib/x.php5', '/x.pht', '/x.phps',
    '/.user.ini', '/.htaccess', '/.env', '/.git/config', '/sub/.user.ini',
])
def test_guard_denies_webshell_paths(uri):
    assert _denied(uri), uri


@pytest.mark.parametrize('uri', [
    '/index.php', '/admin/upload.php', '/api/cache.php', '/uploads/logo.jpg',
    '/wp-content/uploads/2026/11/photo.webp', '/temporary/x.php',
    '/.well-known/acme-challenge/token', '/assets/app.js',
])
def test_guard_keeps_normal_paths(uri):
    assert not _denied(uri), uri


def test_guard_sits_before_the_php_handler_and_is_idempotent():
    once = ensure_vhost_guard(CP_VHOST)
    assert ensure_vhost_guard(once) == once
    assert once.count('katman-php-guard begin') == 1
    assert once.index('katman-php-guard begin') < once.index('location ~ \\.php$')
    assert 'disable_symlinks if_not_owner from=$document_root;' in once
    assert strip_vhost_guard(once) == CP_VHOST
    assert vhost_guard_current(once) and not vhost_guard_current(CP_VHOST)
    # the document root parser still sees exactly one root
    assert parse_vhost_root(once) == '/home/ks000000000000400080/htdocs/app.test'


def test_guard_covers_every_server_block_and_refreshes_outdated_rules():
    two = CP_VHOST + CP_VHOST.replace('listen 80;', 'listen 8080;')
    guarded = ensure_vhost_guard(two)
    assert guarded.count('katman-php-guard begin') == 2
    outdated = guarded.replace('|temp)/', ')/', 1)
    assert not vhost_guard_current(outdated)
    assert ensure_vhost_guard(outdated) == guarded


def test_guard_requires_a_document_root():
    with pytest.raises(ValueError):
        ensure_vhost_guard('server { listen 80; }\n')
    assert not vhost_guard_current('server { listen 80; }\n')
