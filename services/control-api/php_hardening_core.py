"""Pure PHP hardening policy shared by the control API and the root helper.

Stdlib only: the root helper imports this module from its own directory, so it
must never pull FastAPI, psycopg or any request-scoped dependency.

Profiles are the single source of truth for pool limits and the matching systemd
slice. The database row (``site_php_settings``) is the effective value; rows
seeded from a profile are identical to ``defaults_for``.
"""
from __future__ import annotations

import os
import re

PHP_VERSION = '8.3'
# Every version installed on the development host. The control API keeps the
# EOL matrix; this tuple is only the shared syntax/identity allow-list.
SUPPORTED_PHP_VERSIONS = ('7.1', '7.2', '7.3', '7.4', '8.0', '8.1', '8.2',
                          '8.3', '8.4', '8.5')
PHP_VERSION_RE = re.compile(r'^[0-9]{1,2}\.[0-9]{1,2}$')


def valid_php_version(value):
    return (isinstance(value, str) and bool(PHP_VERSION_RE.fullmatch(value))
            and value in SUPPORTED_PHP_VERSIONS)

PROFILES = {
    'micro': {
        'max_children': 4,
        'memory_limit_mb': 256,
        'max_requests': 500,
        'max_execution_time': 60,
        'request_terminate_timeout': 65,
        'upload_max_filesize_mb': 8,
        'post_max_size_mb': 10,
        'tasks_max': 32,
        'cpu_millis': 250,
        'memory_max_mb': 512,
    },
    'small': {
        'max_children': 8,
        'memory_limit_mb': 512,
        'max_requests': 500,
        'max_execution_time': 60,
        'request_terminate_timeout': 65,
        'upload_max_filesize_mb': 16,
        'post_max_size_mb': 20,
        'tasks_max': 64,
        'cpu_millis': 500,
        'memory_max_mb': 1024,
    },
}

BOOL_FIELDS = ('composer_enabled', 'composer_scripts')
INT_FIELDS = (
    'max_children', 'memory_limit_mb', 'max_requests', 'max_execution_time',
    'request_terminate_timeout', 'upload_max_filesize_mb', 'post_max_size_mb',
    'tasks_max', 'cpu_millis', 'memory_max_mb',
)

# Hard safety ceilings. An override may tighten but never escape these bounds;
# the same table is enforced by the database CHECK constraints.
BOUNDS = {
    'max_children': (1, 32),
    'memory_limit_mb': (64, 2048),
    'max_requests': (50, 100000),
    'max_execution_time': (5, 600),
    'request_terminate_timeout': (5, 900),
    'upload_max_filesize_mb': (1, 512),
    'post_max_size_mb': (1, 1024),
    'tasks_max': (4, 512),
    'cpu_millis': (50, 1000),
    'memory_max_mb': (128, 4096),
}

# Required by the M1 acceptance harness, plus ``putenv``.
#
# ``putenv`` used to stay enabled for framework environment handling, but it is
# the standard way around this list: ``putenv('LD_PRELOAD=/tmp/x.so')`` followed
# by ``mail()`` (or ``error_log(..., 1)`` / ``mb_send_mail``) makes PHP spawn
# ``/bin/sh -c sendmail`` with an attacker library preloaded, i.e. arbitrary
# commands despite the disabled exec family. Disabling ``mail`` is not enough
# because ``error_log`` type 1 calls the mailer internally, so the environment
# write itself is what has to go. ``getenv``, ``$_ENV`` and ``$_SERVER`` keep
# working; phpdotenv (Laravel) detects a missing ``putenv`` and skips it.
DISABLED_FUNCTIONS = (
    'exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen',
    'pcntl_exec', 'pcntl_fork', 'dl', 'curl_exec', 'curl_multi_exec',
    'show_source', 'putenv',
)

# FPM only hands these extensions to the interpreter. The FPM default is
# ``.php .phar``; pinning ``.php`` drops ``.phar`` and makes the "image that is
# really PHP" upload (``shell.jpg``, ``x.phtml``) a non-executable file even
# if an nginx rule is ever missing.
LIMIT_EXTENSIONS = '.php'


def pool_guard_lines(logs_dir=None):
    """Pool lines shared by managed and service pools (webshell defences).

    * ``auto_prepend_file`` / ``auto_append_file`` are locked with
      ``php_admin_value``: a planted ``.user.ini`` with
      ``auto_prepend_file=logo.jpg`` is the usual way a webshell hidden in an
      "image" is made to run on every request, and admin values cannot be
      overridden from ``.user.ini``.
    * ``mail.add_x_header`` + ``mail.log`` record which script sent each
      message, so a spam-sending shell is traceable to a file.
    """
    lines = [
        f'security.limit_extensions = {LIMIT_EXTENSIONS}',
        'php_admin_value[auto_prepend_file] = none',
        'php_admin_value[auto_append_file] = none',
        'php_admin_flag[mail.add_x_header] = on',
    ]
    # ``mail.log`` only where the pool user owns the log directory; the stock
    # ``default`` pool logs under /var/log, which www-data cannot write.
    if logs_dir:
        logs_dir = _safe_path(logs_dir, 'Günlük dizini')
        lines.append(f'php_admin_value[mail.log] = {logs_dir}/mail.log')
    return lines


SITE_ID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
USER = re.compile(r'^ks[0-9a-f]{18}$')
DOMAIN = re.compile(r'^[a-z0-9](?:[a-z0-9.-]{0,126}[a-z0-9])?$')
LISTEN = re.compile(r'^\s*listen\s*=\s*127\.0\.0\.1:(\d{2,5})\s*$', re.MULTILINE)


def valid_uuid(value):
    return isinstance(value, str) and bool(SITE_ID.match(value))


def site_user(site_id):
    """Must match site_helper.provision(); the acceptance harness derives it."""
    return 'ks' + str(site_id).replace('-', '')[:18]


def slice_name(site_id):
    """Flat slice name: a UUID's hyphens would create five nested slices.

    The site user is unique and the acceptance harness matches the cgroup by
    user, so ``cloudpanel-ks<hex>.slice`` stays at depth two.
    """
    if not valid_uuid(site_id):
        raise ValueError('Site kimliği geçersiz')
    return 'cloudpanel-' + site_user(site_id) + '.slice'


def defaults_for(profile):
    if profile not in PROFILES:
        raise ValueError('Unknown profile')
    return dict(PROFILES[profile])


def settings_from_row(profile, row=None):
    """Merge a database row over profile defaults; ignore unknown columns."""
    merged = defaults_for(profile)
    if row:
        for key in INT_FIELDS + BOOL_FIELDS:
            if row.get(key) is not None:
                merged[key] = row[key]
    return merged


def _int(value, name):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f'{name} tam sayı olmalı')
    low, high = BOUNDS[name]
    if not low <= value <= high:
        raise ValueError(f'{name} {low}..{high} aralığında olmalı')
    return value


def validate_override(profile, current, patch):
    """Return the merged settings or raise ValueError with a Turkish message."""
    if not isinstance(patch, dict):
        raise ValueError('Geçersiz ayar gövdesi')
    unknown = set(patch) - set(INT_FIELDS) - set(BOOL_FIELDS)
    if unknown:
        raise ValueError('Bilinmeyen alan: ' + ', '.join(sorted(unknown)))
    merged = dict(current)
    for key, value in patch.items():
        if key in BOOL_FIELDS:
            if not isinstance(value, bool):
                raise ValueError(f'{key} mantıksal olmalı')
            merged[key] = value
        else:
            merged[key] = _int(value, key)
    if merged['request_terminate_timeout'] < merged['max_execution_time']:
        raise ValueError('request_terminate_timeout max_execution_time değerinden küçük olamaz')
    if merged['post_max_size_mb'] < merged['upload_max_filesize_mb']:
        raise ValueError('post_max_size upload_max_filesize değerinden küçük olamaz')
    if merged['memory_max_mb'] < merged['memory_limit_mb']:
        raise ValueError('memory_max_mb memory_limit_mb değerinden küçük olamaz')
    return merged


def cpu_percent(cpu_millis):
    value = int(cpu_millis) / 10.0
    if value <= 0:
        raise ValueError('CPU kotası geçersiz')
    text = ('%.2f' % value).rstrip('0').rstrip('.')
    return text + '%'


def _safe_path(value, label):
    text = os.path.normpath(str(value or ''))
    if not text.startswith('/') or any(c in text for c in '\x00\n\r;') or '..' in text.split('/'):
        raise ValueError(f'{label} güvenli değil')
    return text


def storage_paths(home):
    root = _safe_path(home, 'Ev dizini')
    return {
        'storage': os.path.join(root, 'storage'),
        'sessions': os.path.join(root, 'storage', 'sessions'),
        'tmp': os.path.join(root, 'storage', 'tmp'),
        'cache': os.path.join(root, 'storage', 'cache'),
        'logs': os.path.join(root, 'logs', 'php'),
    }


def render_pool(domain, user, port, docroot, home, settings):
    """Deterministic pool file. ``port`` is the clpctl-assigned loopback port."""
    if not DOMAIN.match(domain or ''):
        raise ValueError('Alan adı geçersiz')
    if not USER.match(user or ''):
        raise ValueError('Site kullanıcısı geçersiz')
    port = int(port)
    if not 1024 <= port <= 65535:
        raise ValueError('Dinleme portu geçersiz')
    docroot = _safe_path(docroot, 'Belge kökü')
    paths = storage_paths(home)
    basedir = docroot + ':' + paths['storage']
    disabled = ','.join(DISABLED_FUNCTIONS)
    lines = [
        '; Managed by cloudpanel-php-hardening; do not edit.',
        f'[{domain}]',
        f'listen = 127.0.0.1:{port}',
        f'user = {user}',
        f'group = {user}',
        'listen.allowed_clients = 127.0.0.1',
        'pm = ondemand',
        f"pm.max_children = {settings['max_children']}",
        'pm.process_idle_timeout = 10s',
        f"pm.max_requests = {settings['max_requests']}",
        'listen.backlog = 511',
        'pm.status_path = /status',
        f"request_terminate_timeout = {settings['request_terminate_timeout']}s",
        'rlimit_files = 131072',
        'rlimit_core = 0',
        'catch_workers_output = yes',
        f"php_admin_value[memory_limit] = {settings['memory_limit_mb']}M",
        f"php_admin_value[max_execution_time] = {settings['max_execution_time']}",
        'php_admin_value[max_input_time] = 60',
        'php_admin_value[max_input_vars] = 10000',
        'php_admin_value[date.timezone] = UTC',
        f'php_admin_value[open_basedir] = {basedir}',
        f'php_admin_value[disable_functions] = {disabled}',
        'php_admin_value[allow_url_fopen] = Off',
        'php_admin_value[allow_url_include] = Off',
        'php_admin_value[expose_php] = Off',
        'php_admin_value[display_errors] = Off',
        'php_admin_value[log_errors] = On',
        f"php_admin_value[error_log] = {paths['logs']}/error.log",
        f"php_admin_value[upload_max_filesize] = {settings['upload_max_filesize_mb']}M",
        f"php_admin_value[post_max_size] = {settings['post_max_size_mb']}M",
        'php_admin_value[file_uploads] = On',
        'php_admin_value[max_file_uploads] = 20',
        'php_admin_value[session.cookie_httponly] = 1',
        'php_admin_value[session.cookie_secure] = 1',
        'php_admin_value[session.cookie_samesite] = Lax',
        'php_admin_value[session.use_strict_mode] = 1',
        'php_admin_value[session.use_only_cookies] = 1',
        f"php_admin_value[session.save_path] = {paths['sessions']}",
        'php_admin_value[session.sid_length] = 48',
        'php_admin_value[session.sid_bits_per_character] = 6',
        f"php_admin_value[sys_temp_dir] = {paths['tmp']}",
        'php_admin_value[opcache.enable] = 1',
        'php_admin_value[opcache.memory_consumption] = 128',
        'php_admin_value[opcache.max_accelerated_files] = 20000',
        'php_admin_value[opcache.validate_timestamps] = 1',
        'php_admin_value[opcache.revalidate_freq] = 2',
        'php_admin_value[cgi.fix_pathinfo] = 0',
        *pool_guard_lines(paths['logs']),
        '',
    ]
    return '\n'.join(lines)


def render_master(domain, user, site_id, version=PHP_VERSION):
    """Per-site FPM master: loads exactly one pool, never the shared glob."""
    if not valid_uuid(site_id):
        raise ValueError('Site kimliği geçersiz')
    if not DOMAIN.match(domain or ''):
        raise ValueError('Alan adı geçersiz')
    if not re.fullmatch(r'[0-9]{1,2}\.[0-9]{1,2}', version or ''):
        raise ValueError('PHP sürümü geçersiz')
    return '\n'.join([
        '; Managed by cloudpanel-php-hardening; do not edit.',
        '[global]',
        f'pid = /run/php/php{version}-fpm-{site_id}.pid',
        f'error_log = /var/log/php{version}-fpm-{site_id}.log',
        'daemonize = no',
        'emergency_restart_threshold = 10',
        'emergency_restart_interval = 1m',
        'process_control_timeout = 10s',
        f'include = /etc/php/{version}/fpm/pool.d/{domain}.conf',
        '',
    ])


def render_slice(site_id, domain, settings):
    if not valid_uuid(site_id):
        raise ValueError('Site kimliği geçersiz')
    return '\n'.join([
        '[Unit]',
        f'Description=CloudPanel PHP resource envelope {site_id}',
        '',
        '[Slice]',
        f"MemoryMax={settings['memory_max_mb']}M",
        f"CPUQuota={cpu_percent(settings['cpu_millis'])}",
        f"TasksMax={settings['tasks_max']}",
        '',
    ])


def render_unit(site_id, domain, version=PHP_VERSION):
    """Per-site systemd unit; ``version`` selects the FPM binary and config."""
    if not valid_uuid(site_id):
        raise ValueError('Site kimliği geçersiz')
    if not DOMAIN.match(domain or ''):
        raise ValueError('Alan adı geçersiz')
    if not re.fullmatch(r'[0-9]{1,2}\.[0-9]{1,2}', version or ''):
        raise ValueError('PHP sürümü geçersiz')
    conf = f'/etc/php/{version}/fpm/sites/{site_id}.conf'
    return '\n'.join([
        '[Unit]',
        f'Description=CloudPanel PHP-FPM pool {domain}',
        'After=network.target',
        '',
        '[Service]',
        'Type=notify',
        f'Slice={slice_name(site_id)}',
        f'PIDFile=/run/php/php{version}-fpm-{site_id}.pid',
        f'ExecStart=/usr/sbin/php-fpm{version} --nodaemonize --fpm-config {conf}',
        'ExecReload=/bin/kill -USR2 $MAINPID',
        'Restart=on-failure',
        'RestartSec=3',
        'LimitNOFILE=131072',
        'NoNewPrivileges=true',
        '',
        '[Install]',
        'WantedBy=multi-user.target',
        '',
    ])


# The folder served to visitors when it is not the project root itself
# (cloudpanel-web-rules, "Çalışma dizini"): the marker repeats the added part,
# so everything that needs the project root can take it off again.
_WORKDIR = re.compile(r'(?m)^([ \t]*root[ \t]+[^;\s]+?)(/[^;\s]+);[ \t]*# katman-workdir \2[ \t]*$')


def split_workdir(text):
    """(text with every root line at the project root, '/public' or '')"""
    found = _WORKDIR.search(text or '')
    return _WORKDIR.sub(r'\1;', text or ''), found[2] if found else ''


def parse_vhost_root(text):
    """The project root: a working directory marked in the vhost is not part of it."""
    text = split_workdir(text)[0]
    roots = [os.path.normpath(match.strip()) for match in
             re.findall(r'(?:^|[;{}])\s*root\s+([^;]+);', text or '', re.MULTILINE)]
    unique = sorted(set(roots))
    if not unique:
        raise ValueError('Vhost belge kökü bulunamadı')
    if len(unique) != 1:
        raise ValueError('Vhost birden fazla farklı belge kökü içeriyor')
    return unique[0]


def acceptable_docroot(docroot, site_id, user, domain):
    root = os.path.normpath(docroot)
    starter = f'/home/{user}/htdocs/{domain}'
    release = f'/opt/cloudpanel-releases/{site_id}/'
    return root == starter or root.startswith(release)


def parse_listen(pool_text):
    match = LISTEN.search(pool_text or '')
    if not match:
        raise ValueError('Pool dinleme portu bulunamadı')
    return int(match.group(1))


# --------------------------------------------------------------------------
# Legacy / service pools and drift detection
#
# The managed per-site pools above are the only ones with a private FPM master
# and a cgroup slice. PHP's stock ``default`` pool (one per installed version)
# and the legacy demo pool stay in the shared ``php<version>-fpm.service``;
# their envelope is the service cgroup, not a per-site slice. They still get
# the same INI hardening so no unhardened FastCGI listener is left on the host.
# --------------------------------------------------------------------------

DEFAULT_DOCROOT = '/var/www/html'
SERVICE_ENVELOPE = {'MemoryMax': '640M', 'CPUQuota': '50%', 'TasksMax': '64'}
POOL_NAME = re.compile(r'^(?:default|[a-z0-9](?:[a-z0-9.-]{0,126}[a-z0-9])?)$')
ACCOUNT = re.compile(r'^[a-z_][a-z0-9_-]{0,31}$')
DIRECTIVE = re.compile(r'^([A-Za-z0-9_.]+(?:\[[^\]\r\n]+\])?)\s*=\s*(.*?)\s*$')
VHOST_PHP_VALUE = re.compile(
    r'(?ms)^[ \t]*fastcgi_param[ \t]+PHP_VALUE[ \t]+".*?";[ \t]*\n?')
VHOST_FASTCGI = re.compile(r'fastcgi_pass\s+127\.0\.0\.1:(\d+)\s*;')


def _version_parts(value):
    parts = tuple(int(item) for item in re.findall(r'\d+', str(value))[:2])
    if len(parts) != 2:
        raise ValueError('PHP sürümü geçersiz')
    return parts


def version_key(version):
    return _version_parts(version)


def version_at_least(version, minimum):
    return _version_parts(version) >= _version_parts(minimum)


def _account(value, label):
    if not ACCOUNT.match(value or ''):
        raise ValueError(f'{label} geçersiz')
    return value


def render_service_pool(name, user, version, port, basedir, error_log,
                        session_dir, temp_dir, settings=None):
    """Pool for the shared FPM service (stock ``default`` and the legacy demo).

    No site storage layout and no per-site slice: the pool lives under the
    ``php<version>-fpm.service`` cgroup. ``basedir`` is the explicit
    ``open_basedir`` allow-list (docroot first).
    """
    if not POOL_NAME.match(name or ''):
        raise ValueError('Havuz adı geçersiz')
    _account(user, 'Havuz kullanıcısı')
    _version_parts(version)
    port = int(port)
    if not 1024 <= port <= 65535:
        raise ValueError('Dinleme portu geçersiz')
    roots = [_safe_path(item, 'open_basedir') for item in basedir if item]
    if not roots:
        raise ValueError('open_basedir boş olamaz')
    error_log = _safe_path(error_log, 'Hata günlüğü')
    session_dir = _safe_path(session_dir, 'Oturum dizini')
    temp_dir = _safe_path(temp_dir, 'Geçici dizin')
    policy = dict(settings or defaults_for('micro'))
    disabled = ','.join(DISABLED_FUNCTIONS)
    lines = [
        '; Managed by cloudpanel-php-hardening; do not edit.',
        f'[{name}]',
        f'listen = 127.0.0.1:{port}',
        f'user = {user}',
        f'group = {user}',
        'listen.allowed_clients = 127.0.0.1',
        'pm = ondemand',
        f"pm.max_children = {policy['max_children']}",
        'pm.process_idle_timeout = 10s',
        f"pm.max_requests = {policy['max_requests']}",
        'listen.backlog = 511',
        'pm.status_path = /status',
        f"request_terminate_timeout = {policy['request_terminate_timeout']}s",
        'rlimit_files = 131072',
        'rlimit_core = 0',
        'catch_workers_output = yes',
        f"php_admin_value[memory_limit] = {policy['memory_limit_mb']}M",
        f"php_admin_value[max_execution_time] = {policy['max_execution_time']}",
        'php_admin_value[max_input_time] = 60',
        'php_admin_value[max_input_vars] = 10000',
        'php_admin_value[date.timezone] = UTC',
        'php_admin_value[open_basedir] = ' + ':'.join(roots),
        f'php_admin_value[disable_functions] = {disabled}',
        'php_admin_value[allow_url_fopen] = Off',
        'php_admin_value[allow_url_include] = Off',
        'php_admin_value[expose_php] = Off',
        'php_admin_value[display_errors] = Off',
        'php_admin_value[log_errors] = On',
        f'php_admin_value[error_log] = {error_log}',
        f"php_admin_value[upload_max_filesize] = {policy['upload_max_filesize_mb']}M",
        f"php_admin_value[post_max_size] = {policy['post_max_size_mb']}M",
        'php_admin_value[file_uploads] = On',
        'php_admin_value[max_file_uploads] = 20',
        'php_admin_value[session.cookie_httponly] = 1',
        'php_admin_value[session.cookie_secure] = 1',
        'php_admin_value[session.use_strict_mode] = 1',
        'php_admin_value[session.use_only_cookies] = 1',
        f'php_admin_value[session.save_path] = {session_dir}',
        'php_admin_value[session.sid_length] = 48',
        'php_admin_value[session.sid_bits_per_character] = 6',
        f'php_admin_value[sys_temp_dir] = {temp_dir}',
        'php_admin_value[opcache.enable] = 1',
        'php_admin_value[opcache.memory_consumption] = 128',
        'php_admin_value[opcache.max_accelerated_files] = 20000',
        'php_admin_value[opcache.validate_timestamps] = 1',
        'php_admin_value[opcache.revalidate_freq] = 2',
        'php_admin_value[cgi.fix_pathinfo] = 0',
        *pool_guard_lines(None if os.path.dirname(error_log) == '/var/log'
                         else os.path.dirname(error_log)),
    ]
    # session.cookie_samesite exists from PHP 7.3; an unknown INI name makes
    # older FPM versions log a warning on every start.
    if version_at_least(version, '7.3'):
        index = next(i for i, line in enumerate(lines)
                     if line.startswith('php_admin_value[session.cookie_secure]'))
        lines.insert(index + 1, 'php_admin_value[session.cookie_samesite] = Lax')
    return '\n'.join(lines) + '\n'


def render_default_pool(version, port, settings=None):
    """Stock ``default`` pool: micro limits, no vhost owns it."""
    return render_service_pool(
        'default', 'www-data', version, port,
        [DEFAULT_DOCROOT, '/var/lib/php/sessions', '/tmp'],
        f'/var/log/php{version}-fpm-default.log',
        '/var/lib/php/sessions', '/tmp', settings)


def render_demo_pool(domain, user, version, port, docroot, home, settings=None):
    """Legacy demo pool: keeps its account, gains the site INI hardening."""
    paths = storage_paths(home)
    return render_service_pool(
        domain, user, version, port, [docroot, paths['storage']],
        f"{paths['logs']}/error.log", paths['sessions'], paths['tmp'], settings)


def render_service_dropin(version):
    """systemd drop-in: the shared FPM service is the resource envelope."""
    _version_parts(version)
    return '\n'.join([
        '# Managed by cloudpanel-php-hardening; do not edit.',
        '[Service]',
        f"MemoryMax={SERVICE_ENVELOPE['MemoryMax']}",
        f"CPUQuota={SERVICE_ENVELOPE['CPUQuota']}",
        f"TasksMax={SERVICE_ENVELOPE['TasksMax']}",
        '',
    ])


def parse_pool(text):
    """Return ``(section, [(key, value), ...])`` in file order."""
    section = None
    items = []
    for raw in (text or '').splitlines():
        line = raw.strip()
        if not line or line[0] in ';#':
            continue
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1].strip()
            continue
        match = DIRECTIVE.match(line)
        if match:
            items.append((match.group(1), match.group(2)))
    return section, items


def diff_pool(expected, actual):
    """Semantic pool drift: missing, extra or changed directive.

    Returns ``[{'key', 'expected', 'actual'}, ...]``; an empty list means the
    parsed pools are equivalent, so a canonical rewrite would be a no-op.
    """
    expected_section, expected_items = parse_pool(expected)
    actual_section, actual_items = parse_pool(actual)
    expected_map = dict(expected_items)
    actual_map = dict(actual_items)
    changes = []
    if expected_section != actual_section:
        changes.append({'key': 'section', 'expected': expected_section,
                        'actual': actual_section})
    for key, value in expected_items:
        if key not in actual_map:
            changes.append({'key': key, 'expected': value, 'actual': None})
        elif actual_map[key] != value:
            changes.append({'key': key, 'expected': value,
                            'actual': actual_map[key]})
    for key, value in actual_items:
        if key not in expected_map:
            changes.append({'key': key, 'expected': None, 'actual': value})
    return changes


def vhost_php_value_present(text):
    """True when the vhost carries clpctl's FastCGI PHP_VALUE override."""
    return bool(VHOST_PHP_VALUE.search(text or ''))


def strip_vhost_php_value(text):
    """Remove the PHP_VALUE block; every other directive is preserved."""
    return VHOST_PHP_VALUE.sub('', text or '')


def vhost_fastcgi_ports(text):
    return [int(port) for port in VHOST_FASTCGI.findall(text or '')]


def set_vhost_fastcgi_port(text, port):
    """Point every FastCGI upstream at ``port``; return (text, replacements).

    The vhost owns the loopback port while the FPM master owns the binary, so a
    version switch normally keeps the port. Re-writing makes the invariant
    explicit and keeps a drifted vhost from silently serving the old pool.
    """
    port = int(port)
    if not 1024 <= port <= 65535:
        raise ValueError('Dinleme portu geçersiz')
    return VHOST_FASTCGI.subn(f'fastcgi_pass 127.0.0.1:{port};', text or '')


# --------------------------------------------------------------------------
# nginx webshell guard
#
# A managed block placed right after every ``root`` line of a PHP vhost, i.e.
# before CloudPanel's ``location ~ \.php$``. nginx tries regex locations in
# file order, so these ``deny`` rules win over the FastCGI handler.
#
# * PHP is never executed from directories that applications write to
#   (``uploads``, ``upload``, ``cache``, ``tmp``, ``temp`` at any depth, so
#   ``wp-content/uploads`` is covered). A shell dropped there returns 403.
# * Alternative PHP extensions (``.phtml``, ``.phar``, ``.pht``, ``.php5``...)
#   are denied everywhere: FPM refuses them (``security.limit_extensions``)
#   and without this rule nginx would serve their source as plain text.
# * Dotfiles (``.user.ini``, ``.htaccess``, ``.env``, ``.git``) are denied,
#   ``.well-known`` (ACME) stays reachable.
# * ``disable_symlinks if_not_owner``: nginx workers run as root on this host,
#   so a symlink inside a docroot pointing at another site's file (or
#   /etc/shadow) would otherwise be served. A link is only followed when it and
#   its target have the same owner.
# --------------------------------------------------------------------------

GUARD_BEGIN = '# katman-php-guard begin (managed by cloudpanel-php-hardening)'
GUARD_END = '# katman-php-guard end'
WRITABLE_DIRS = ('uploads', 'upload', 'cache', 'tmp', 'temp')
ALT_PHP_EXT = r'(?:phtml|phar|pht|phps|php[0-9])'
GUARD_LINES = (
    'disable_symlinks if_not_owner from=$document_root;',
    r'location ~ /\.(?!well-known(?:/|$)) { deny all; }',
    r'location ~* /(?:' + '|'.join(WRITABLE_DIRS) + r')/.*\.(?:php|' + ALT_PHP_EXT[3:-1]
    + r')$ { deny all; }',
    r'location ~* \.' + ALT_PHP_EXT + r'$ { deny all; }',
)
# Pages for what nginx itself has to answer in the server that runs PHP: a
# missing file, PHP not answering. The application's own 404 and 500 pages stay
# (WordPress, Laravel, an API's JSON), so FastCGI answers are not intercepted.
PAGE_LINES = ['error_page %s @katman_%s;' % (code, code) for code in (404, 500, 502, 503, 504)] + [
    'location @katman_%s { add_header Cache-Control "no-store" always; include /etc/nginx/katman-pages/%s.conf; }'
    % (code, code) for code in (404, 500, 502, 503, 504)]
_INTERCEPT = re.compile(r'(?m)^([ \t]*)fastcgi_intercept_errors on;[ \t]*$')
_PASSED = re.compile(r'(?m)^([ \t]*)fastcgi_intercept_errors off; # katman-pages$')
_GUARD_BLOCK = re.compile(
    r'(?m)^[ \t]*' + re.escape(GUARD_BEGIN) + r'\n(?:.*\n)*?[ \t]*'
    + re.escape(GUARD_END) + r'[ \t]*\n?')
_ROOT_LINE = re.compile(r'(?m)^([ \t]*)root[ \t]+[^;\n]+;[ \t]*(?:# katman-workdir [^\n]*)?$')


def render_vhost_guard(indent='  ', project=None, pages=False):
    """project: set when root is a folder inside it. That folder belongs to the
    site and could be swapped for a symlink, so the check starts above it."""
    body = [indent + GUARD_BEGIN]
    body += [indent + (line.replace('$document_root', project) if project else line)
             for line in GUARD_LINES]
    if pages:
        body += [indent + line for line in PAGE_LINES]
    body.append(indent + GUARD_END)
    return '\n'.join(body)


def strip_vhost_guard(text):
    return _PASSED.sub(r'\1fastcgi_intercept_errors on;', _GUARD_BLOCK.sub('', text or ''))


def ensure_vhost_guard(text):
    """Return ``text`` with exactly one guard block after each ``root`` line.

    Idempotent: an existing (possibly outdated) block is removed first, so the
    rendered rules are always the current ones. Raises when the vhost has no
    ``root`` (not a PHP docroot vhost).
    """
    clean = strip_vhost_guard(text)
    if not _ROOT_LINE.search(clean):
        raise ValueError('Vhost belge kökü bulunamadı')
    def guarded(match):
        marked = _WORKDIR.match(match.group(0))
        project = marked[1].split()[1] if marked else None
        server = re.split(r'(?m)^[ \t]*server[ \t]*\{', clean[match.end():], maxsplit=1)[0]
        return match.group(0) + '\n' + render_vhost_guard(match.group(1) or '  ', project, 'fastcgi_pass' in server)
    return _INTERCEPT.sub(r'\1fastcgi_intercept_errors off; # katman-pages', _ROOT_LINE.sub(guarded, clean))


def vhost_guard_current(text):
    """True when every ``root`` line carries the current guard block."""
    try:
        return ensure_vhost_guard(text) == (text or '')
    except ValueError:
        return False
