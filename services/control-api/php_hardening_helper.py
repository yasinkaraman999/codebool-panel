#!/usr/bin/python3 -I
"""Root boundary for per-site PHP limits.

Exact verbs only (apply/show/storage/composer-status/cleanup/reconcile) plus one
canonical UUID. The helper re-reads the site and its settings from PostgreSQL,
derives every path from the site id/domain, and never accepts a limit, path or
program from argv. Every mutation is journalled in memory and rolled back when
php-fpm -t or systemd rejects it.
"""
from __future__ import annotations

import fcntl
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time

ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'HOME': '/root'}
PHP = '8.3'  # default only; every mutation reads the site's php_version row
SYSTEMD = '/usr/bin/systemctl'
NGINX = '/usr/sbin/nginx'
UNIT_DIR = Path('/etc/systemd/system')
LOCK = Path('/run/lock/cloudpanel-php-hardening.lock')
STORAGE_QUOTA_MB = 256
VERBS = {'apply', 'show', 'storage', 'composer-status', 'cleanup', 'switch-version'}
PHP_ROOT = Path('/etc/php')
BACKUP_ROOT = Path('/var/backups/cloudpanel-php-hardening')
RECONCILE_FLAGS = {'--all', '--dry-run', '--apply'}
SYSTEMD_UNIT_DIR = Path('/etc/systemd/system')
NGINX_SITES = Path('/etc/nginx/sites-enabled')
CURL = '/usr/bin/curl'


def php_layout(version):
    """Root-owned paths for one installed PHP version.

    ``PHP_ROOT`` is a module global so the helper tests can redirect every
    path into a temporary tree without touching /etc.
    """
    if not core.valid_php_version(version):
        raise Failure('unsupported PHP version')
    root = PHP_ROOT / version / 'fpm'
    return {'version': version, 'root': root,
            'pool_dir': root / 'pool.d',
            'master_dir': root / 'sites',
            'master_conf': root / 'php-fpm.conf',
            'fpm': '/usr/sbin/php-fpm' + version}



def _load_core():
    location = Path(__file__).resolve().with_name('php_hardening_core.py')
    info = location.lstat()
    if stat.S_ISLNK(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
        raise RuntimeError('Untrusted policy module')
    spec = importlib.util.spec_from_file_location('php_hardening_core', location)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


core = _load_core()


class Failure(Exception):
    pass


class NotFound(Failure):
    pass


def command(args, timeout=60):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                            check=False, env=ENV, cwd='/')
    if result.returncode:
        raise Failure(' '.join(args[:2]) + ' failed')
    return result.stdout


def psql(sql, timeout=20):
    raw = command(['/usr/sbin/runuser', '-u', 'postgres', '--', '/usr/bin/psql',
                   '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-d', 'cloudpanel_control', '-c', sql],
                  timeout)
    lines = [line for line in raw.splitlines() if line.strip()]
    if not lines:
        raise NotFound('site not found')
    return lines[-1]


def site_record(site_id):
    if not core.valid_uuid(site_id):
        raise Failure('canonical UUID required')
    sql = (
        "SELECT json_build_object("
        "'id',s.id,'domain',s.domain,'profile',coalesce(s.profile,'micro'),'kind',s.kind,'state',s.state,"
        "'max_children',coalesce(p.max_children,CASE s.profile WHEN 'small' THEN 8 ELSE 4 END),"
        "'memory_limit_mb',coalesce(p.memory_limit_mb,CASE s.profile WHEN 'small' THEN 512 ELSE 256 END),"
        "'max_requests',coalesce(p.max_requests,500),"
        "'max_execution_time',coalesce(p.max_execution_time,60),"
        "'request_terminate_timeout',coalesce(p.request_terminate_timeout,65),"
        "'upload_max_filesize_mb',coalesce(p.upload_max_filesize_mb,CASE s.profile WHEN 'small' THEN 16 ELSE 8 END),"
        "'post_max_size_mb',coalesce(p.post_max_size_mb,CASE s.profile WHEN 'small' THEN 20 ELSE 10 END),"
        "'tasks_max',coalesce(p.tasks_max,CASE s.profile WHEN 'small' THEN 64 ELSE 32 END),"
        "'cpu_millis',coalesce(p.cpu_millis,CASE s.profile WHEN 'small' THEN 500 ELSE 250 END),"
        "'memory_max_mb',coalesce(p.memory_max_mb,CASE s.profile WHEN 'small' THEN 1024 ELSE 512 END),"
        "'php_version',coalesce(p.php_version,'8.3'),"
        "'php_version_previous',p.php_version_previous,"
        "'php_version_updated_at',p.php_version_updated_at)"
        " FROM sites s LEFT JOIN site_php_settings p ON p.site_id=s.id"
        " WHERE s.id='" + site_id + "' AND s.kind='php'"
    )
    raw = psql(sql)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        raise Failure('invalid database payload') from None


def settings(record):
    keys = core.INT_FIELDS if hasattr(core, 'INT_FIELDS') else ()
    return {key: record[key] for key in keys}


def account(user):
    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        raise NotFound('site user missing') from None
    if entry.pw_uid < 1000 or entry.pw_dir != '/home/' + user:
        raise Failure('site user mismatch')
    return entry


def trusted_file(path):
    info = Path(path).lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise Failure('untrusted file')
    if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022 or info.st_nlink != 1:
        raise Failure('untrusted file')


def trusted_dir(path):
    for item in [Path(path), *Path(path).parents]:
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise Failure('untrusted directory')
        if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
            raise Failure('untrusted directory')


def atomic(path, text, mode=0o644):
    path = Path(path)
    trusted_dir(path.parent)
    if path.exists() or path.is_symlink():
        trusted_file(path)
    temp = path.parent / ('.tmp-' + secrets.token_hex(12))
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'w') as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def vhost_root(domain, site_id, user):
    path = NGINX_SITES / (domain + '.conf')
    if not path.exists():
        raise NotFound('vhost missing')
    if path.is_symlink() or not path.is_file():
        raise Failure('untrusted vhost')
    trusted_file(path)
    root = core.parse_vhost_root(path.read_text())
    if not core.acceptable_docroot(root, site_id, user, domain):
        raise Failure('unexpected document root')
    return root


def seal_docroot(home, entry, domain):
    """The site user may read the starter tree but never write to it.

    Nginx runs as root on this host and the sealed release tree lives under
    /opt, so the starter tree only needs to be readable. Keeping it root-owned
    also denies the common ``touch $HOME/htdocs/...`` escape.
    """
    for target in (Path(home) / 'htdocs', Path(home) / 'htdocs' / domain):
        if not target.is_dir() or target.is_symlink():
            continue
        # 1775 = opened by cloudpanel-sftp while the site has an SFTP account.
        opened = target.name == domain and target.stat().st_mode & stat.S_ISVTX
        os.chown(target, 0, entry.pw_gid)
        os.chmod(target, 0o1775 if opened else 0o755)


def strip_vhost_php_value(vhost):
    """Remove clpctl's fastcgi PHP_VALUE block and install the webshell guard.

    FastCGI PHP_VALUE is applied after the FPM pool and silently overrides
    php_admin_value (observed: 512M/64M from the vhost won over 256M/8M in the
    pool). The pool is now the single owner of every PHP setting.

    The same write installs ``core.ensure_vhost_guard`` (no PHP from upload /
    cache dirs, no alternative PHP extensions, no dotfiles, owner-checked
    symlinks). A vhost nginx rejects is restored before the error surfaces, so
    a failed apply never leaves nginx unable to reload.
    """
    trusted_file(vhost)
    original = vhost.read_text()
    updated = core.ensure_vhost_guard(core.strip_vhost_php_value(original))
    if updated != original:
        mode = stat.S_IMODE(vhost.stat().st_mode) or 0o644
        atomic(vhost, updated, 0o644)
        try:
            command([NGINX, '-t'], 20)
        except Exception:
            atomic(vhost, original, mode)
            raise
        command([SYSTEMD, 'reload', 'nginx'], 20)
    return updated


def prepare_storage(home, entry):
    paths = core.storage_paths(home)
    for key in ('storage', 'sessions', 'tmp', 'cache', 'logs'):
        target = Path(paths[key])
        if target.is_symlink():
            raise Failure('storage symlink rejected')
        target.mkdir(mode=0o750, parents=True, exist_ok=True)
        os.chown(target, entry.pw_uid, entry.pw_gid)
        os.chmod(target, 0o750)
    os.chown(Path(home), entry.pw_uid, entry.pw_gid)
    return paths


def composer_home(home, entry):
    root = Path(home) / '.composer'
    if root.is_symlink():
        raise Failure('composer home symlink rejected')
    root.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chown(root, entry.pw_uid, entry.pw_gid)
    os.chmod(root, 0o750)
    cache = root / 'cache'
    cache.mkdir(mode=0o750, exist_ok=True)
    os.chown(cache, entry.pw_uid, entry.pw_gid)
    os.chmod(cache, 0o750)
    config = root / 'config.json'
    if not config.exists() and not config.is_symlink():
        payload = json.dumps({'config': {'cache-dir': str(cache),
                                         'cache-files-maxsize': '256MiB'}}, indent=2) + '\n'
        fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
        try:
            os.fchown(fd, entry.pw_uid, entry.pw_gid)
            os.fchmod(fd, 0o640)
            with os.fdopen(fd, 'w') as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            pass


def capture(paths):
    state = {}
    for path in paths:
        path = Path(path)
        if path.exists():
            trusted_file(path)
            state[path] = (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
        else:
            state[path] = None
    return state


def restore(state):
    for path, value in state.items():
        if value is None:
            try:
                Path(path).unlink()
            except FileNotFoundError:
                pass
        else:
            atomic(path, value[0].decode(), value[1])


def unit_name(site_id):
    return f'cloudpanel-php-{site_id}.service'


def slice_name(site_id):
    return core.slice_name(site_id)


def apply(site_id):
    record = site_record(site_id)
    user = core.site_user(site_id)
    entry = account(user)
    domain = record['domain']
    if not core.DOMAIN.match(domain):
        raise Failure('invalid domain')
    version = _record_version(record)
    layout = php_layout(version)
    policy = settings(record)
    home = entry.pw_dir
    docroot = vhost_root(domain, site_id, user)
    vhost = NGINX_SITES / (domain + '.conf')
    strip_vhost_php_value(vhost)
    pool = layout['pool_dir'] / (domain + '.conf')
    if not pool.is_file() or pool.is_symlink():
        raise Failure('site pool missing')
    trusted_file(pool)
    port = core.parse_listen(pool.read_text())
    master = layout['master_dir'] / (site_id + '.conf')
    slice_file = UNIT_DIR / slice_name(site_id)
    unit_file = UNIT_DIR / unit_name(site_id)
    trusted_file(layout['master_conf'])
    shared_plan = _shared_plan(layout, {domain + '.conf'})

    pool_text = core.render_pool(domain, user, port, docroot, home, policy)
    master_text = core.render_master(domain, user, site_id, version)
    slice_text = core.render_slice(site_id, domain, policy)
    unit_text = core.render_unit(site_id, domain, version)
    files = (pool, master, slice_file, unit_file)
    desired = dict(zip(files, (pool_text, master_text, slice_text, unit_text)))
    prepare_storage(home, entry)
    seal_docroot(home, entry, domain)
    composer_home(home, entry)
    # Re-running apply on a converged site must not churn configs or restart
    # the unit; only a real drift falls through to the write/restart path.
    drifted = _drifted_files(desired)
    if not drifted and not shared_plan['changed'] and is_active(site_id) and _port_open(port):
        try:
            verify_envelope(site_id, policy)
        except Failure:
            drifted = list(desired)
        else:
            return {'status': 'ready', 'site': site_id, 'unit': unit_name(site_id),
                    'slice': slice_name(site_id), 'port': port, 'docroot': docroot,
                    'settings': policy, 'php_version': version, 'changed': False}
    state = capture(files if not shared_plan['changed']
                    else (*files, layout['master_conf']))
    was_active = is_active(site_id)
    try:
        layout['master_dir'].mkdir(mode=0o755, parents=True, exist_ok=True)
        trusted_dir(layout['master_dir'])
        atomic(pool, pool_text)
        atomic(master, master_text)
        atomic(slice_file, slice_text)
        atomic(unit_file, unit_text)
        if shared_plan['changed']:
            _write_shared(layout, shared_plan)
        command([layout['fpm'], '-t', '-y', str(master)])
        command([layout['fpm'], '-t'])
        command([SYSTEMD, 'daemon-reload'])
        if shared_plan['changed']:
            reload_shared(version)
        command([SYSTEMD, 'enable', unit_name(site_id)])
        command([SYSTEMD, 'restart', unit_name(site_id)])
        try:
            command([SYSTEMD, 'set-property', '--runtime', slice_name(site_id),
                     f"MemoryMax={policy['memory_max_mb']}M",
                     f"CPUQuota={core.cpu_percent(policy['cpu_millis'])}",
                     f"TasksMax={policy['tasks_max']}"], 30)
        except Failure:
            pass
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if is_active(site_id) and _port_open(port):
                break
            time.sleep(.3)
        else:
            raise Failure('pool did not become ready')
        verify_envelope(site_id, policy)
    except Exception:
        restore(state)
        _reload_after_restore(was_active, site_id, version)
        raise
    return {'status': 'ready', 'site': site_id, 'unit': unit_name(site_id),
            'slice': slice_name(site_id), 'port': port, 'docroot': docroot,
            'settings': policy, 'php_version': version, 'changed': True}


def _record_version(record):
    value = str(record.get('php_version') or PHP)
    if value not in php_versions():
        raise NotFound('PHP version is not installed')
    return value


def _reload_after_restore(was_active, site_id, version):
    try:
        command([SYSTEMD, 'daemon-reload'])
    except Exception:
        pass
    try:
        command([php_layout(version)['fpm'], '-t'])
        reload_shared(version)
    except Exception:
        pass
    try:
        if was_active:
            command([SYSTEMD, 'restart', unit_name(site_id)])
        else:
            command([SYSTEMD, 'stop', unit_name(site_id)])
    except Exception:
        pass


def find_pools(domain):
    """Every per-site pool file for ``domain`` across installed versions."""
    if not core.DOMAIN.match(domain or ''):
        raise Failure('invalid domain')
    found = []
    for version in php_versions():
        path = php_layout(version)['pool_dir'] / (domain + '.conf')
        if path.is_file() and not path.is_symlink():
            found.append((version, path))
    return found


def _managed_pool_names(version):
    names = set()
    layout = php_layout(version)
    if layout['master_dir'].is_dir():
        for master in layout['master_dir'].glob('*.conf'):
            for line in _read(master).splitlines():
                if line.startswith('include = ') and '/pool.d/' in line:
                    names.add(os.path.basename(line.split('=', 1)[1].strip()))
    return names


def _shared_plan(layout, extra_managed=frozenset()):
    """Normalise a shared php-fpm.conf so it never loads a per-site pool.

    Versions other than 8.3 ship ``include=pool.d/*.conf``. A managed pool in
    that directory would be bound twice (shared service + private master), so
    the glob is expanded to the non-managed pools and any explicit include of a
    managed pool is dropped. The [global] section is preserved byte-for-byte.
    """
    path = layout['master_conf']
    current = _read(path)
    managed = _managed_pool_names(layout['version']) | set(extra_managed)
    pool_dir = layout['pool_dir']
    lines = current.splitlines(keepends=True)
    output = []
    changed = False
    for line in lines:
        stripped = line.strip()
        if not (stripped.startswith('include=') or stripped.startswith('include =')):
            output.append(line)
            continue
        target = stripped.split('=', 1)[1].strip()
        if target.endswith('pool.d/*.conf'):
            changed = True
            names = []
            if pool_dir.is_dir():
                names = sorted(p.name for p in pool_dir.glob('*.conf')
                               if p.name not in managed)
            if names:
                output.extend(f'include={pool_dir / name}\n' for name in names)
            else:
                output.append('; CloudPanel: per-site pools load in their own masters\n')
            continue
        if '/pool.d/' in target and os.path.basename(target) in managed:
            changed = True
            continue
        output.append(line)
    updated = ''.join(output)
    return {'path': path, 'current': current, 'updated': updated,
            'changed': changed and updated != current}


def _write_shared(layout, plan):
    if plan['changed']:
        _write(plan['path'], plan['updated'])
        command([layout['fpm'], '-t'], 20)


def _unit_main_version(unit):
    try:
        raw = command([SYSTEMD, 'show', unit, '-p', 'MainPID', '--value'], 20).strip()
    except Failure:
        return None
    if not raw or raw == '0':
        return None
    try:
        exe = os.readlink(f'/proc/{raw}/exe')
    except OSError:
        return None
    match = re.search(r'php-fpm([0-9]+\.[0-9]+)$', exe)
    return match.group(1) if match else None


def _http_ok(domain):
    url = 'https://' + domain + '/index.php'
    args = [CURL, '--silent', '--show-error', '--fail', '--insecure',
            '--noproxy', '*', '--max-time', '3',
            '--resolve', domain + ':443:127.0.0.1', url]
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        result = subprocess.run(args, capture_output=True, text=True,
                                env=ENV, timeout=5, check=False, cwd='/')
        if result.returncode == 0:
            return True
        time.sleep(.4)
    return False


def verify_switch(domain, site_id, version):
    """HTTP 200 plus a process/CLI PHP-version probe, never a blind restart."""
    if not _http_ok(domain):
        raise Failure('site health check failed')
    active = _unit_main_version(unit_name(site_id))
    if active != version:
        raise Failure('FPM process still runs PHP ' + str(active))
    cli = command(['/usr/bin/php' + version, '-r', 'echo PHP_VERSION;'], 15).strip()
    if not cli.startswith(version):
        raise Failure('PHP CLI probe mismatch')
    return {'http': True, 'version': cli.split()[0], 'process_version': active}


def switch_version(site_id):
    """Move one site to the php_version already written to its settings row.

    Only the site's private master is restarted. The old pool is removed and
    both shared includes are made explicit so two FPM services can never bind
    the same loopback port. Every touched byte is captured and restored when
    php-fpm -t, systemd or the HTTP/version probe fails.
    """
    record = site_record(site_id)
    if record.get('kind') != 'php':
        raise Failure('not a PHP site')
    target = _record_version(record)
    layout = php_layout(target)
    user = core.site_user(site_id)
    entry = account(user)
    domain = record['domain']
    if not core.DOMAIN.match(domain):
        raise Failure('invalid domain')
    policy = settings(record)
    home = entry.pw_dir
    docroot = vhost_root(domain, site_id, user)
    vhost = NGINX_SITES / (domain + '.conf')
    trusted_file(vhost)
    matches = find_pools(domain)
    if not matches:
        raise NotFound('site pool missing')
    if len(matches) != 1:
        raise Failure('ambiguous site pool')
    old_version, old_pool = matches[0]
    old_layout = php_layout(old_version)
    port = core.parse_listen(_read(old_pool))
    target_pool = layout['pool_dir'] / (domain + '.conf')
    target_master = layout['master_dir'] / (site_id + '.conf')
    old_master = old_layout['master_dir'] / (site_id + '.conf')
    unit_file = UNIT_DIR / unit_name(site_id)
    slice_file = UNIT_DIR / slice_name(site_id)

    vhost_text = vhost.read_text()
    try:
        guarded = core.ensure_vhost_guard(core.strip_vhost_php_value(vhost_text))
    except ValueError:
        raise Failure('vhost document root missing') from None
    vhost_updated, replacements = core.set_vhost_fastcgi_port(guarded, port)
    if not replacements:
        raise Failure('vhost FastCGI upstream missing')

    old_shared = _shared_plan(old_layout, {domain + '.conf'})
    new_shared = _shared_plan(layout, {domain + '.conf'})
    files = [old_pool, old_master, target_pool, target_master, unit_file,
             slice_file, vhost]
    for plan in (old_shared, new_shared):
        if plan['changed'] and plan['path'] not in files:
            files.append(plan['path'])
    state = capture(files)
    was_active = is_active(site_id)
    try:
        layout['pool_dir'].mkdir(mode=0o755, parents=True, exist_ok=True)
        layout['master_dir'].mkdir(mode=0o755, parents=True, exist_ok=True)
        trusted_dir(layout['master_dir'])
        atomic(target_pool, core.render_pool(domain, user, port, docroot, home, policy))
        atomic(target_master, core.render_master(domain, user, site_id, target))
        atomic(slice_file, core.render_slice(site_id, domain, policy))
        atomic(unit_file, core.render_unit(site_id, domain, target))
        if old_pool != target_pool and old_pool.exists():
            old_pool.unlink()
        if old_master != target_master and old_master.exists():
            old_master.unlink()
        if old_shared['changed']:
            _write_shared(old_layout, old_shared)
        if new_shared['changed']:
            _write_shared(layout, new_shared)
        atomic(vhost, vhost_updated)
        command([layout['fpm'], '-t', '-y', str(target_master)])
        command([layout['fpm'], '-t'])
        command([SYSTEMD, 'daemon-reload'])
        if old_shared['changed']:
            reload_shared(old_version)
        if new_shared['changed'] and target != old_version:
            reload_shared(target)
        command([SYSTEMD, 'enable', unit_name(site_id)])
        command([SYSTEMD, 'restart', unit_name(site_id)])
        try:
            command([SYSTEMD, 'set-property', '--runtime', slice_name(site_id),
                     f"MemoryMax={policy['memory_max_mb']}M",
                     f"CPUQuota={core.cpu_percent(policy['cpu_millis'])}",
                     f"TasksMax={policy['tasks_max']}"], 30)
        except Failure:
            pass
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if is_active(site_id) and _port_open(port):
                break
            time.sleep(.3)
        else:
            raise Failure('pool did not become ready')
        verify_envelope(site_id, policy)
        health = verify_switch(domain, site_id, target)
    except Exception:
        restore(state)
        try:
            command([SYSTEMD, 'daemon-reload'])
        except Exception:
            pass
        for version in {old_version, target}:
            try:
                reload_shared(version)
            except Exception:
                pass
        _reload_after_restore(was_active, site_id, old_version)
        raise
    park_unused_versions()
    return {'status': 'ready', 'site': site_id, 'unit': unit_name(site_id),
            'slice': slice_name(site_id), 'port': port, 'docroot': docroot,
            'php_version': target, 'from': old_version, 'to': target,
            'health': health, 'changed': True}


def _drifted_files(desired):
    drifted = []
    for path, expected in desired.items():
        if path.exists():
            trusted_file(path)
            if path.read_text() != expected:
                drifted.append(path)
        else:
            drifted.append(path)
    return drifted


def _exists(unit):
    result = subprocess.run([SYSTEMD, 'show', unit, '-p', 'LoadState'], capture_output=True,
                            text=True, env=ENV, check=False)
    return 'LoadState=loaded' in result.stdout


def is_active(site_id):
    if not _exists(unit_name(site_id)):
        return False
    result = subprocess.run([SYSTEMD, 'is-active', unit_name(site_id)],
                            capture_output=True, text=True, env=ENV, check=False)
    return result.stdout.strip() == 'active'


def _port_open(port):
    import socket
    with socket.socket() as sock:
        sock.settimeout(.5)
        return sock.connect_ex(('127.0.0.1', port)) == 0


def cgroup_dir(site_id):
    # A slice named cloudpanel-<uuid>.slice is a child of cloudpanel.slice, so
    # the unified cgroup path is not /sys/fs/cgroup/<name>. Resolve it from
    # systemd instead of assuming a depth.
    try:
        relative = command([SYSTEMD, 'show', slice_name(site_id), '-p', 'ControlGroup', '--value']).strip()
    except Failure:
        return Path('/nonexistent')
    if not relative or relative == '/':
        return Path('/nonexistent')
    return Path('/sys/fs/cgroup') / relative.lstrip('/')


def verify_envelope(site_id, policy):
    root = cgroup_dir(site_id)
    if not root.is_dir():
        raise Failure('slice cgroup missing')
    try:
        pids = (root / 'pids.max').read_text().strip()
        cpu = (root / 'cpu.max').read_text().split()
        memory = (root / 'memory.max').read_text().strip()
    except OSError:
        raise Failure('slice limits unreadable') from None
    expected_cpu = int(policy['cpu_millis']) * 1000
    if pids != str(policy['tasks_max']):
        raise Failure('TasksMax not enforced')
    if len(cpu) != 2 or int(cpu[0]) > expected_cpu:
        raise Failure('CPUQuota not enforced')
    if memory != str(int(policy['memory_max_mb']) * 1024 * 1024):
        raise Failure('MemoryMax not enforced')


def show(site_id):
    record = site_record(site_id)
    root = cgroup_dir(site_id)
    result = {'status': 'ok', 'site': site_id, 'unit': unit_name(site_id),
              'slice': slice_name(site_id), 'domain': record['domain'],
              'php_version': record.get('php_version'),
              'php_version_previous': record.get('php_version_previous')}
    result['unit_active'] = is_active(site_id)
    if root.is_dir():
        for name, key in (('memory.current', 'memory_current'), ('memory.max', 'memory_max'),
                          ('pids.current', 'pids_current'), ('pids.max', 'pids_max'),
                          ('cpu.max', 'cpu_max')):
            try:
                raw = (root / name).read_text().strip()
            except OSError:
                continue
            if name == 'memory.current':
                result[key] = int(raw)
            elif name == 'pids.current':
                result[key] = int(raw)
            else:
                result[key] = raw
        try:
            for line in (root / 'cpu.stat').read_text().splitlines():
                if line.startswith('usage_usec'):
                    result['cpu_usage_usec'] = int(line.split()[1])
        except (OSError, ValueError):
            pass
    return result


def storage(site_id):
    record = site_record(site_id)
    user = core.site_user(site_id)
    entry = account(user)
    path = Path(entry.pw_dir) / 'storage'
    if path.is_symlink():
        raise Failure('storage symlink rejected')
    if not path.is_dir():
        return {'status': 'ok', 'site': site_id, 'bytes': 0, 'files': 0}
    total = 0
    files = 0
    seen = 0
    deadline = time.monotonic() + 30
    stack = [path]
    while stack and time.monotonic() < deadline and seen < 200000:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for item in entries:
                    seen += 1
                    if item.is_symlink():
                        continue
                    if item.is_dir(follow_symlinks=False):
                        stack.append(Path(item.path))
                    elif item.is_file(follow_symlinks=False):
                        info = item.stat(follow_symlinks=False)
                        total += info.st_size
                        files += 1
        except OSError:
            continue
    return {'status': 'ok', 'site': site_id, 'bytes': total, 'files': files,
            'truncated': bool(stack) or seen >= 200000}


def composer_status(site_id):
    record = site_record(site_id)
    user = core.site_user(site_id)
    entry = account(user)
    home = entry.pw_dir
    binary = '/usr/local/bin/composer'
    if not Path(binary).is_file():
        return {'status': 'ok', 'site': site_id, 'available': False, 'version': None,
                'cache_dir': None, 'cache_bytes': 0, 'quota_mb': STORAGE_QUOTA_MB,
                'scripts': bool(record.get('composer_scripts'))}
    base = ['/usr/sbin/runuser', '-u', user, '--', '/usr/bin/env', 'HOME=' + home,
            'COMPOSER_HOME=' + home + '/.composer', 'PATH=/usr/local/bin:/usr/bin:/bin']
    version = command(base + [binary, '--version', '--no-interaction'], 30).strip().splitlines()[0]
    try:
        cache = command(base + [binary, 'config', '--global', 'cache-dir'], 30).strip().splitlines()[-1]
    except Failure:
        cache = home + '/.composer/cache'
    size = 0
    root = Path(cache)
    if root.is_dir() and not root.is_symlink():
        for base_dir, dirs, names in os.walk(root, followlinks=False):
            for name in names:
                try:
                    info = os.lstat(os.path.join(base_dir, name))
                except OSError:
                    continue
                if stat.S_ISREG(info.st_mode):
                    size += info.st_size
    return {'status': 'ok', 'site': site_id, 'available': True, 'version': version,
            'cache_dir': cache, 'cache_bytes': size, 'quota_mb': STORAGE_QUOTA_MB,
            'scripts': bool(record.get('composer_scripts'))}


def cleanup(site_id):
    unit = unit_name(site_id)
    # The slice goes too: apply() sets its envelope with `set-property
    # --runtime`, whose drop-ins under /run/systemd/system.control keep a
    # deleted site's slice loaded and active until reboot (smoke test
    # 2026-12-15). Stop it, then `revert` removes those drop-ins.
    for args in (('stop', unit), ('disable', unit), ('stop', slice_name(site_id))):
        try:
            command([SYSTEMD, *args], 30)
        except Failure:
            pass
    removed = []
    targets = [UNIT_DIR / unit, UNIT_DIR / slice_name(site_id)]
    for version in php_versions():
        targets.append(php_layout(version)['master_dir'] / (site_id + '.conf'))
    for path in targets:
        try:
            if path.exists() or path.is_symlink():
                trusted_file(path)
                path.unlink()
                removed.append(str(path))
        except (Failure, OSError):
            continue
    for args in (('revert', slice_name(site_id)), ('daemon-reload',)):
        try:
            command([SYSTEMD, *args], 30)
        except Failure:
            pass
    return {'status': 'ok', 'site': site_id, 'removed': removed}


def remove_orphans():
    removed = []
    if UNIT_DIR.is_dir():
        for path in sorted(UNIT_DIR.glob('cloudpanel-php-*.service')):
            match = re.fullmatch(r'cloudpanel-php-([0-9a-f-]{36})\.service', path.name)
            if not match:
                continue
            site_id = match.group(1)
            if not core.valid_uuid(site_id):
                continue
            try:
                record = site_record(site_id)
                user = core.site_user(site_id)
                account(user)
                vhost_root(record['domain'], site_id, user)
                if not find_pools(record['domain']):
                    raise NotFound('pool missing')
                continue
            except NotFound:
                try:
                    removed.append(cleanup(site_id))
                except Failure:
                    continue
            except Failure:
                # PostgreSQL/IO error: never tear down a live unit on a
                # transient failure. The next timer tick re-evaluates.
                continue
    return {'status': 'ok', 'reconciled': removed}


def php_versions():
    versions = []
    if not PHP_ROOT.is_dir():
        return versions
    for child in sorted(PHP_ROOT.iterdir()):
        if re.fullmatch(r'\d+\.\d+', child.name) and (
                child / 'fpm' / 'pool.d' / 'default.conf').is_file():
            versions.append(child.name)
    return sorted(versions, key=core.version_key)


def _read(path):
    path = Path(path)
    if not path.exists():
        return ''
    trusted_file(path)
    return path.read_text()


def _write(path, text, mode=0o644):
    path = Path(path)
    if path.exists() or path.is_symlink():
        trusted_file(path)
    atomic(path, text, mode)


def backup_config(path, tag):
    path = Path(path)
    if not path.is_file():
        return None
    stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
    target_dir = BACKUP_ROOT / stamp
    target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    for item in (BACKUP_ROOT, target_dir):
        os.chmod(item, 0o700)
    target = target_dir / (tag + '-' + path.name)
    shutil.copy2(path, target)
    os.chmod(target, 0o600)
    return str(target)


def prepare_storage_legacy(entry):
    """Demo storage layout: same 0750 tree, no release sealing."""
    paths = core.storage_paths(entry.pw_dir)
    for key in ('storage', 'sessions', 'tmp', 'cache', 'logs'):
        target = Path(paths[key])
        if target.is_symlink():
            raise Failure('storage symlink rejected')
        target.mkdir(mode=0o750, parents=True, exist_ok=True)
        os.chown(target, entry.pw_uid, entry.pw_gid)
        os.chmod(target, 0o750)


def fpm_test(version):
    binary = f'/usr/sbin/php-fpm{version}'
    result = subprocess.run([binary, '-t'], capture_output=True, text=True,
                            env=ENV, timeout=60, check=False, cwd='/')
    if result.returncode:
        detail = (result.stderr or result.stdout).strip().replace('\n', ' ')[:300]
        raise Failure(f'php-fpm{version} -t failed: {detail}')
    return True


def shared_active(version):
    result = subprocess.run([SYSTEMD, 'is-active', f'php{version}-fpm'],
                            capture_output=True, text=True, env=ENV, check=False)
    return result.stdout.strip() == 'active'


def reload_shared(version):
    """Reload a shared php<v>-fpm. Old versions are parked (stopped) by
    cloudpanel-php-versions while no site uses them; site pools run in their
    own units, so a parked service just reads its config at the next start."""
    if shared_active(version):
        command([SYSTEMD, 'reload', f'php{version}-fpm'])


PHP_VERSIONS_TOOL = '/usr/local/sbin/cloudpanel-php-versions'


def park_unused_versions():
    """Best effort: start a newly used old version, park the one left behind."""
    if os.path.exists(PHP_VERSIONS_TOOL):
        subprocess.run([PHP_VERSIONS_TOOL, 'reconcile'], capture_output=True,
                       env=ENV, timeout=180, check=False, cwd='/')


def reload_version(version):
    if not shared_active(version):
        return
    command([SYSTEMD, 'reload', f'php{version}-fpm'], 30)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        result = subprocess.run([SYSTEMD, 'is-active', f'php{version}-fpm'],
                                capture_output=True, text=True, env=ENV, check=False)
        if result.stdout.strip() == 'active':
            return
        time.sleep(.3)
    raise Failure(f'php{version}-fpm not active after reload')


def _pool_files():
    """Pools loaded by a shared service: ``default`` plus legacy demo pools."""
    managed = set()
    for version in php_versions():
        managed |= _managed_pool_names(version)
    for version in php_versions():
        pool_dir = PHP_ROOT / version / 'fpm' / 'pool.d'
        for path in sorted(pool_dir.glob('*.conf')):
            if path.name in managed or path.name in ('global.conf',):
                continue
            yield version, path, _read(path)


def pool_user(pool_text):
    _, items = core.parse_pool(pool_text)
    for key, value in items:
        if key == 'user':
            return value
    raise Failure('pool user missing')


def legacy_vhost(domain, user):
    vhost = NGINX_SITES / (domain + '.conf')
    if not vhost.is_file() or vhost.is_symlink():
        raise NotFound('vhost missing')
    trusted_file(vhost)
    text = vhost.read_text()
    root = core.parse_vhost_root(text)
    expected = os.path.normpath(f'/home/{user}/htdocs/{domain}')
    if os.path.normpath(root) != expected:
        raise Failure('unexpected legacy document root')
    return vhost, root, text


def _drift_entry(kind, changes, **fields):
    entry = {'kind': kind, 'change_count': len(changes), 'changes': changes}
    entry.update(fields)
    return entry


def _site_domains():
    """Domains of *managed* PHP sites (canonical UUID, kind='php').

    The legacy demos also have a row in ``sites`` but with a non-UUID id and
    ``kind IS NULL``; they are the pools this reconcile owns.
    """
    sql = ("SELECT domain FROM sites WHERE kind='php'"
           " AND id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'")
    raw = command(['/usr/sbin/runuser', '-u', 'postgres', '--', '/usr/bin/psql',
                   '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
                   '-d', 'cloudpanel_control', '-c', sql], 30)
    return {line.strip() for line in raw.splitlines() if line.strip()}


def _legacy_plan(all_scope):
    """Return (report entries, pool writes, vhost fixes)."""
    report = []
    writes = []
    vhosts = []
    errors = []
    try:
        known_domains = _site_domains()
    except Failure as error:
        # Without the database we cannot tell a legacy pool from a managed one;
        # only the stock ``default`` pool is safe to touch.
        known_domains = None
        errors.append({'database': str(error)[:160]})
    for version, path, current in _pool_files():
        if not current:
            continue
        try:
            port = core.parse_listen(current)
        except ValueError as error:
            errors.append({'pool': str(path), 'error': str(error)[:160]})
            continue
        if path.name == 'default.conf':
            expected = core.render_default_pool(version, port)
            changes = core.diff_pool(expected, current)
            if changes:
                report.append(_drift_entry('default-pool', changes, version=version,
                                           pool=str(path), port=port))
                writes.append((version, path, expected, 'default', None))
            continue
        # Legacy pool: section name is the domain, the account is not a ks* id.
        domain, _ = core.parse_pool(current)
        if not domain:
            continue
        if known_domains is None or domain in known_domains:
            continue
        try:
            user = pool_user(current)
            entry = account(user)
            vhost, docroot, vhost_text = legacy_vhost(domain, user)
            expected = core.render_demo_pool(domain, user, version, port,
                                             docroot, entry.pw_dir)
        except (Failure, ValueError) as error:
            errors.append({'pool': str(path), 'error': str(error)[:160]})
            continue
        changes = core.diff_pool(expected, current)
        if changes:
            report.append(_drift_entry('legacy-pool', changes, version=version,
                                       pool=str(path), domain=domain, port=port))
            writes.append((version, path, expected, 'legacy-' + domain, entry))
        if all_scope:
            vchanges = []
            if core.vhost_php_value_present(vhost_text):
                vchanges.append({'key': 'fastcgi_param PHP_VALUE',
                                 'expected': None, 'actual': 'present'})
            if not core.vhost_guard_current(vhost_text):
                vchanges.append({'key': 'katman-php-guard',
                                 'expected': 'present', 'actual': 'missing/outdated'})
            ports = core.vhost_fastcgi_ports(vhost_text)
            if ports and port not in ports:
                vchanges.append({'key': 'fastcgi_pass',
                                 'expected': f'127.0.0.1:{port}',
                                 'actual': ','.join(str(item) for item in ports)})
            if vchanges:
                report.append(_drift_entry('legacy-vhost', vchanges,
                                           domain=domain, vhost=str(vhost)))
                vhosts.append((vhost, domain))
    return report, writes, vhosts, errors


def _envelope_path(version):
    return (SYSTEMD_UNIT_DIR / f'php{version}-fpm.service.d'
            / '50-cloudpanel-hardening.conf')


def _envelope_plan():
    report = []
    writes = []
    for version in php_versions():
        path = _envelope_path(version)
        expected = core.render_service_dropin(version)
        current = _read(path) if path.exists() else ''
        changes = core.diff_pool(expected, current)
        if changes:
            report.append(_drift_entry('service-envelope', changes, version=version,
                                       dropin=str(path)))
            writes.append((version, path, expected))
    return report, writes


def verify_service_envelope(version):
    expected_memory = int(core.SERVICE_ENVELOPE['MemoryMax'].rstrip('M')) * 1024 * 1024
    # CPUQuota 50% is reported by systemd as 500ms.
    cases = (('MemoryMax', str(expected_memory)),
             ('TasksMax', str(core.SERVICE_ENVELOPE['TasksMax'])),
             ('CPUQuotaPerSecUSec', '500ms'))
    for prop, expected in cases:
        actual = command([SYSTEMD, 'show', f'php{version}-fpm',
                          '-p', prop, '--value'], 20).strip()
        if actual != expected:
            raise Failure(f'{prop} not enforced on php{version}-fpm ({actual})')


def _write_pools(writes):
    """Write, validate and reload per version; restore on any failure."""
    originals = {}
    touched = {}
    backups = []
    for version, path, expected, tag, entry in writes:
        if entry is not None:
            prepare_storage_legacy(entry)
        info = path.stat()
        originals[path] = (path.read_text(), stat.S_IMODE(info.st_mode))
        backups.append(backup_config(path, tag))
        _write(path, expected)
        touched.setdefault(version, []).append(path)
    reloaded = []
    for version in sorted(touched, key=core.version_key):
        try:
            fpm_test(version)
            reload_version(version)
        except Exception:
            for path in touched[version]:
                text, mode = originals[path]
                _write(path, text, mode)
            try:
                fpm_test(version)
                reload_version(version)
            except Exception:
                pass
            raise
        reloaded.append(version)
    return [item for item in backups if item], reloaded


def _fix_vhost(path, domain):
    text = path.read_text()
    updated = core.ensure_vhost_guard(core.strip_vhost_php_value(text))
    if updated == text:
        return False
    backup_config(path, 'vhost-' + domain)
    _write(path, updated)
    try:
        command([NGINX, '-t'], 20)
    except Failure:
        _write(path, text)
        raise
    command([SYSTEMD, 'reload', 'nginx'], 20)
    return True


def _managed_site_ids():
    sql = ("SELECT id FROM sites WHERE kind='php' AND state IN ('ready','provisioning')"
           " AND id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'"
           ' ORDER BY id')
    raw = command(['/usr/sbin/runuser', '-u', 'postgres', '--', '/usr/bin/psql',
                   '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
                   '-d', 'cloudpanel_control', '-c', sql], 30)
    return [line.strip() for line in raw.splitlines() if line.strip()]


def _managed_drift(site_id):
    record = site_record(site_id)
    user = core.site_user(site_id)
    entry = account(user)
    domain = record['domain']
    version = _record_version(record)
    layout = php_layout(version)
    policy = settings(record)
    home = entry.pw_dir
    docroot = vhost_root(domain, site_id, user)
    found = find_pools(domain)
    pool = next((path for _, path in found), layout['pool_dir'] / (domain + '.conf'))
    if not pool.is_file():
        return [{'file': str(pool), 'changes': [
            {'key': 'file', 'expected': 'present', 'actual': 'missing'}]}]
    port = core.parse_listen(_read(pool))
    desired = {
        pool: core.render_pool(domain, user, port, docroot, home, policy),
        layout['master_dir'] / (site_id + '.conf'):
            core.render_master(domain, user, site_id, version),
        UNIT_DIR / slice_name(site_id): core.render_slice(site_id, domain, policy),
        UNIT_DIR / unit_name(site_id): core.render_unit(site_id, domain, version),
    }
    report = []
    for path, expected in desired.items():
        current = _read(path) if path.exists() else ''
        changes = core.diff_pool(expected, current)
        if changes or not path.exists():
            report.append({'file': str(path), 'changes': changes or [
                {'key': 'file', 'expected': 'present', 'actual': 'missing'}]})
    vhost = NGINX_SITES / (domain + '.conf')
    vhost_text = _read(vhost)
    vchanges = []
    if core.vhost_php_value_present(vhost_text):
        vchanges.append({'key': 'fastcgi_param PHP_VALUE', 'expected': None, 'actual': 'present'})
    if not core.vhost_guard_current(vhost_text):
        vchanges.append({'key': 'katman-php-guard', 'expected': 'present',
                         'actual': 'missing/outdated'})
    if vchanges:
        report.append({'file': str(vhost), 'changes': vchanges})
    return report


def run_reconcile(dry_run=True, all_scope=False):
    result = {'status': 'ok', 'mode': 'dry-run' if dry_run else 'apply',
              'scope': 'all' if all_scope else 'legacy', 'drift': [],
              'changed': [], 'reloaded': [], 'backups': [], 'errors': []}
    report, writes, vhosts, errors = _legacy_plan(all_scope)
    result['drift'].extend(report)
    result['errors'].extend(errors)
    envelope_writes = []
    envelopes = []
    if all_scope:
        envelopes, envelope_writes = _envelope_plan()
        result['drift'].extend(envelopes)
    summary = {}
    for item in result['drift']:
        summary[item['kind']] = summary.get(item['kind'], 0) + 1
    result['summary'] = summary
    if dry_run:
        result['drift_count'] = len(result['drift'])
        if result['errors']:
            result['status'] = 'failed'
        return result
    try:
        try:
            removed = remove_orphans().get('reconciled', [])
        except Failure as error:
            removed = []
            result['errors'].append({'orphans': str(error)[:160]})
        if removed:
            result['changed'].extend(item.get('site') for item in removed if item)
        backups, reloaded = _write_pools(writes)
        result['backups'].extend(backups)
        result['reloaded'].extend(reloaded)
        result['changed'].extend(str(item[1]) for item in writes)
        for path, domain in vhosts:
            if _fix_vhost(path, domain):
                result['changed'].append(str(path))
        if envelope_writes:
            for version, path, expected in envelope_writes:
                path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                os.chmod(path.parent, 0o755)
                backup_config(path, 'envelope-' + version)
                _write(path, expected)
            command([SYSTEMD, 'daemon-reload'])
            for version, path, expected in envelope_writes:
                verify_service_envelope(version)
                result['changed'].append(str(path))
        if all_scope:
            for site_id in _managed_site_ids():
                try:
                    drift = _managed_drift(site_id)
                except (Failure, ValueError) as error:
                    result['errors'].append({'site': site_id, 'error': str(error)[:160]})
                    continue
                if not drift:
                    continue
                result['drift'].append({'kind': 'managed-site', 'site': site_id,
                                        'files': drift})
                applied = apply(site_id)
                if applied.get('changed'):
                    result['changed'].append('site:' + site_id)
    except Exception as error:
        result['status'] = 'failed'
        result['errors'].append({'apply': str(error)[:300]})
    if result['errors']:
        result['status'] = 'failed'
    result['drift_count'] = len(result['drift'])
    return result


def main(argv):
    try:
        if os.geteuid() != 0:
            raise Failure('root required')
        if argv and argv[0] == 'reconcile':
            flags = set(argv[1:])
            if flags - RECONCILE_FLAGS or ('--dry-run' in flags and '--apply' in flags):
                raise Failure('unsupported reconcile flags')
            with _lock():
                result = run_reconcile(dry_run='--dry-run' in flags,
                                       all_scope='--all' in flags)
            print(json.dumps(result))
            return 0 if result['status'] == 'ok' else 1
        if len(argv) != 2 or argv[0] not in VERBS or not core.valid_uuid(argv[1]):
            raise Failure('unsupported operation')
        operation, site_id = argv
        with _lock():
            if operation == 'apply':
                result = apply(site_id)
            elif operation == 'show':
                result = show(site_id)
            elif operation == 'storage':
                result = storage(site_id)
            elif operation == 'composer-status':
                result = composer_status(site_id)
            elif operation == 'switch-version':
                result = switch_version(site_id)
            else:
                result = cleanup(site_id)
        print(json.dumps(result))
        return 0
    except Exception as error:
        print(json.dumps({'status': 'failed', 'error': str(error)[:160]}))
        return 1


class _lock:
    def __enter__(self):
        fd = os.open(LOCK, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
            os.close(fd)
            raise Failure('untrusted lock')
        fcntl.flock(fd, fcntl.LOCK_EX)
        self.fd = fd
        return self

    def __exit__(self, *exc):
        try:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally:
            os.close(self.fd)
        return False


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
