"""Per-site PHP version selection (7.1 - 8.5) with a safe, reversible switch.

The module owns three things and nothing else:

* a read-only version/extension inventory (``php -m`` cached for six hours),
* ``POST /sites/{id}/php/version``: validate plan/site/installed version,
  persist it, ask the root helper to re-render the pool/master/unit/vhost and
  restart only that site's private FPM master, then keep the row on success or
  restore it on failure,
* ``GET /admin/php/versions`` for the superadmin matrix.

The browser never receives helper stdout, a path or a program name. Versions
are validated against a compiled allow-list and the installed set; subprocess
calls always use list argv with a fixed binary path.
"""
from __future__ import annotations

import json
import re
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from php_hardening_core import defaults_for, version_key

DEFAULT_VERSION = '8.3'
# release => end of security support. EOL is computed against the current
# date, never trusted from a client.
SUPPORTED = {
    '7.1': '2019-12-01',
    '7.2': '2020-11-30',
    '7.3': '2021-12-06',
    '7.4': '2022-11-28',
    '8.0': '2023-11-26',
    '8.1': '2025-12-31',
    '8.2': '2026-12-31',
    '8.3': '2027-12-31',
    '8.4': '2028-12-31',
    '8.5': '2029-12-31',
}
SUPPORTED_ORDER = ('7.1', '7.2', '7.3', '7.4', '8.0', '8.1', '8.2', '8.3',
                   '8.4', '8.5')
VERSION_RE = re.compile(r'^[0-9]{1,2}\.[0-9]{1,2}$')
EXTENSION_RE = re.compile(r'^[A-Za-z0-9_.-]{1,64}$')
PHP_ROOT = Path('/etc/php')
HELPER = '/usr/local/sbin/cloudpanel-php-hardening'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
EXTENSION_TTL = 6 * 60 * 60
EXTENSION_CACHE = {}
EXTENSION_LOCK = threading.Lock()
INSTALLED_TTL = 60
INSTALLED_CACHE = {'at': 0.0, 'versions': None}

_EXTENSION_SCRIPT = (
    '$out=[];'
    'foreach(get_loaded_extensions() as $name){'
    'try{$r=new ReflectionExtension($name);$v=$r->getVersion();}'
    'catch(Throwable $e){$v=null;}'
    '$out[]=["name"=>$name,"version"=>$v===false?null:$v,"enabled"=>true];}'
    '$dir=ini_get("extension_dir");'
    'if(is_string($dir)&&is_dir($dir)){'
    '$loaded=array_change_key_case(array_flip(get_loaded_extensions()),CASE_LOWER);'
    'foreach(glob($dir."/*.so") as $file){$stem=basename($file,".so");'
    '$bare=preg_replace("/^php_/","",$stem);'
    'if(!isset($loaded[strtolower($stem)])&&!isset($loaded[strtolower($bare)])){'
    '$out[]=["name"=>$bare,"version"=>null,"enabled"=>false];}}}'
    'usort($out,function($a,$b){return strcasecmp($a["name"],$b["name"]);});'
    'echo json_encode($out);'
)


def _now_iso():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


def _iso(value):
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(
            tzinfo=timezone.utc)).isoformat().replace('+00:00', 'Z')
    return value


def supported_versions():
    return list(SUPPORTED_ORDER)


def eol_info(version):
    date = SUPPORTED.get(version)
    if not date:
        return {'eol': True, 'eol_date': None}
    today = datetime.now(timezone.utc).date().isoformat()
    return {'eol': today > date, 'eol_date': date}


def discover_installed():
    """Installed versions with a working FPM default pool, sorted numerically."""
    versions = []
    if not PHP_ROOT.is_dir():
        return versions
    for child in PHP_ROOT.iterdir():
        if child.name in SUPPORTED and (child / 'fpm' / 'pool.d' / 'default.conf').is_file():
            versions.append(child.name)
    return sorted(versions, key=version_key)


def installed_versions():
    now = time.monotonic()
    if INSTALLED_CACHE['versions'] is not None and now - INSTALLED_CACHE['at'] < INSTALLED_TTL:
        return list(INSTALLED_CACHE['versions'])
    versions = discover_installed()
    INSTALLED_CACHE['at'] = now
    INSTALLED_CACHE['versions'] = list(versions)
    return list(versions)


def clear_caches():
    with EXTENSION_LOCK:
        EXTENSION_CACHE.clear()
    INSTALLED_CACHE['versions'] = None
    INSTALLED_CACHE['at'] = 0.0


def _probe_extensions(version):
    binary = '/usr/bin/php' + version
    result = subprocess.run([binary, '-d', 'display_errors=0', '-r', _EXTENSION_SCRIPT],
                            capture_output=True, text=True, timeout=10, check=False,
                            env=ENV, cwd='/')
    if result.returncode == 0:
        try:
            payload = json.loads(result.stdout or '[]')
        except (TypeError, ValueError):
            payload = None
        if isinstance(payload, list):
            clean = []
            for item in payload:
                if not isinstance(item, dict):
                    continue
                name = item.get('name')
                if not isinstance(name, str) or not EXTENSION_RE.fullmatch(name):
                    continue
                version_value = item.get('version')
                clean.append({'name': name,
                              'version': version_value if isinstance(version_value, str) else None,
                              'enabled': bool(item.get('enabled'))})
            return clean
    # Fallback: names only, still bounded and argv-safe.
    fallback = subprocess.run([binary, '-m'], capture_output=True, text=True,
                              timeout=10, check=False, env=ENV, cwd='/')
    if fallback.returncode:
        raise RuntimeError('extension inventory unavailable')
    names = []
    for line in fallback.stdout.splitlines():
        name = line.strip()
        if not name or name.startswith('[') or ' ' in name:
            continue
        if EXTENSION_RE.fullmatch(name):
            names.append(name)
    return [{'name': name, 'version': None, 'enabled': True}
            for name in sorted(set(names), key=str.lower)]


def extension_inventory(version):
    """``php -m``-style inventory with the per-extension version, 6 h cache."""
    if version not in SUPPORTED:
        raise ValueError('unsupported PHP version')
    now = time.monotonic()
    with EXTENSION_LOCK:
        cached = EXTENSION_CACHE.get(version)
        if cached and now - cached[0] < EXTENSION_TTL:
            return [dict(item) for item in cached[1]]
    modules = _probe_extensions(version)
    with EXTENSION_LOCK:
        EXTENSION_CACHE[version] = (now, modules)
    return [dict(item) for item in modules]


def _enabled_names(modules):
    return {str(item['name']).lower() for item in modules if item.get('enabled')}


def extension_drift(version, target):
    if version == target:
        return {'removed': [], 'added': []}
    current = _enabled_names(extension_inventory(version))
    wanted = _enabled_names(extension_inventory(target))
    return {'removed': sorted(current - wanted),
            'added': sorted(wanted - current)}


def plan_allows(limits, version):
    """A plan may pin one version or list several; no key means any version."""
    if not isinstance(limits, dict):
        return True
    allowed = limits.get('php_versions')
    if isinstance(allowed, list) and allowed:
        return version in {str(item) for item in allowed}
    single = limits.get('php_version') or limits.get('php_version_default')
    if isinstance(single, str) and single:
        return version == single
    return True


def _plan_limits(db, site_id):
    try:
        row = db.execute(
            'SELECT sub.limits FROM sites s JOIN subscriptions sub'
            ' ON sub.id=s.subscription_id WHERE s.id=%s', (site_id,)).fetchone()
    except Exception:
        return {}
    if not row:
        return {}
    limits = row.get('limits') if hasattr(row, 'get') else row['limits']
    return limits if isinstance(limits, dict) else {}


def site_version(row):
    return str((row or {}).get('php_version') or DEFAULT_VERSION)


def _version_state(db, site_id):
    try:
        row = db.execute(
            "SELECT coalesce(p.php_version,'8.3') AS php_version,"
            ' p.php_version_previous,p.php_version_updated_at,'
            ' p.max_children,p.memory_limit_mb,p.max_requests,p.max_execution_time,'
            ' p.request_terminate_timeout,p.tasks_max,p.cpu_millis,p.memory_max_mb'
            ' FROM sites s LEFT JOIN site_php_settings p ON p.site_id=s.id'
            ' WHERE s.id=%s', (site_id,)).fetchone()
    except Exception:
        row = None
    return row or {}


def version_entry(version, current, installed, limits):
    info = eol_info(version)
    return {
        'version': version,
        'installed': version in installed,
        'supported': version in SUPPORTED,
        'default': version == DEFAULT_VERSION,
        'current': version == current,
        'plan_allowed': plan_allows(limits, version),
        'eol': info['eol'],
        'eol_date': info['eol_date'],
    }


def php_version_view(db, row, user):
    """Payload merged into the existing ``GET /sites/{id}/php`` response."""
    state = _version_state(db, row['id'])
    current = site_version(state)
    installed = installed_versions()
    limits = _plan_limits(db, row['id'])
    extension_error = None
    modules = []
    by_version = {}
    if current in installed:
        try:
            modules = extension_inventory(current)
        except Exception:
            extension_error = 'Eklenti envanteri alınamadı'
    for version in installed:
        try:
            by_version[version] = extension_inventory(version)
        except Exception:
            continue
    role = (user or {}).get('role')
    can_switch = role in ('superadmin', 'reseller') and row.get('kind') == 'php' \
        and row.get('state') == 'ready'
    return {
        'php_version': current,
        'php_version_previous': state.get('php_version_previous'),
        'php_version_updated_at': _iso(state.get('php_version_updated_at')),
        'handler': 'fpm',
        'available_versions': [version_entry(version, current, installed, limits)
                               for version in SUPPORTED_ORDER],
        'extensions': modules,
        'extensions_by_version': by_version,
        'extensions_error': extension_error,
        'switch_allowed': bool(can_switch),
        'plan_php_versions': limits.get('php_versions') if isinstance(
            limits.get('php_versions'), list) else None,
        'limits': {
            'max_children': state.get('max_children'),
            'memory_limit_mb': state.get('memory_limit_mb'),
            'max_requests': state.get('max_requests'),
            'max_execution_time': state.get('max_execution_time'),
            'request_terminate_timeout': state.get('request_terminate_timeout'),
            'tasks_max': state.get('tasks_max'),
            'cpu_millis': state.get('cpu_millis'),
            'memory_max_mb': state.get('memory_max_mb'),
        },
    }


class VersionIn(BaseModel):
    model_config = ConfigDict(extra='forbid')
    version: str = Field(min_length=3, max_length=8)
    confirm: str | None = Field(default=None, max_length=8)
    required_extensions: list[str] = Field(default_factory=list)


def invoke_version_helper(verb, site_id=None, timeout=180):
    args = ['/usr/bin/sudo', '-n', HELPER, verb]
    if site_id is not None:
        args.append(site_id)
    result = subprocess.run(args, capture_output=True, timeout=timeout,
                            check=False, env=ENV)
    try:
        payload = json.loads(result.stdout or b'{}')
    except (TypeError, ValueError):
        raise RuntimeError('PHP helper returned invalid JSON') from None
    if result.returncode or not isinstance(payload, dict) \
            or payload.get('status') == 'failed':
        raise RuntimeError('PHP version switch failed')
    return payload


def count_pools(version):
    directory = PHP_ROOT / version / 'fpm' / 'pool.d'
    if not directory.is_dir():
        return 0
    return sum(1 for path in directory.glob('*.conf')
               if path.name not in ('global.conf', 'default.conf'))


def install_php_versions(app, connect, authenticate, superadmin, visible_site,
                         helper=None):
    call = helper or invoke_version_helper

    def load(db, site_id):
        return db.execute(
            'SELECT s.id,s.domain,s.kind,s.profile,s.state,s.owner_id,u.reseller_id,'
            ' p.php_version,p.php_version_previous,p.php_version_updated_at,'
            ' p.max_children,p.memory_limit_mb,p.max_requests,p.max_execution_time,'
            ' p.request_terminate_timeout,p.tasks_max,p.cpu_millis,p.memory_max_mb'
            ' FROM sites s LEFT JOIN users u ON u.id=s.owner_id'
            ' LEFT JOIN site_php_settings p ON p.site_id=s.id WHERE s.id=%s',
            (site_id,)).fetchone()

    def audit(db, site, actor, from_version, to_version, status, detail):
        try:
            db.execute(
                'INSERT INTO site_php_version_events(site_id,actor_id,from_version,'
                ' to_version,status,detail) VALUES(%s,%s,%s,%s,%s,%s)',
                (site, (actor or {}).get('id'), from_version, to_version, status,
                 json.dumps(detail)[:4000]))
        except Exception:
            pass

    def job(db, site, actor, status, result):
        try:
            identifier = str(uuid4())
            db.execute(
                "INSERT INTO jobs(id,operation,status,actor_id,site_id,result)"
                " VALUES(%s,'switch-php-version',%s,%s,%s,%s)",
                (identifier, status, (actor or {}).get('id'), site,
                 json.dumps(result)[:4000]))
            return identifier
        except Exception:
            return None

    def ensure_row(db, site, profile):
        policy = defaults_for(profile or 'micro')
        db.execute(
            'INSERT INTO site_php_settings(site_id,max_children,memory_limit_mb,'
            'max_requests,max_execution_time,request_terminate_timeout,'
            'upload_max_filesize_mb,post_max_size_mb,tasks_max,cpu_millis,'
            'memory_max_mb,php_version,php_version_updated_at)'
            ' VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,now())'
            ' ON CONFLICT (site_id) DO NOTHING',
            (site, policy['max_children'], policy['memory_limit_mb'],
             policy['max_requests'], policy['max_execution_time'],
             policy['request_terminate_timeout'], policy['upload_max_filesize_mb'],
             policy['post_max_size_mb'], policy['tasks_max'], policy['cpu_millis'],
             policy['memory_max_mb'], DEFAULT_VERSION))

    @app.post('/sites/{site_id}/php/version')
    def switch_php_version(site_id: str, body: VersionIn, user=Depends(authenticate)):
        version = body.version.strip()
        if not VERSION_RE.fullmatch(version) or version not in SUPPORTED:
            raise HTTPException(422, 'Desteklenmeyen PHP sürümü')
        if body.confirm is not None and body.confirm != version:
            raise HTTPException(422, 'Onay metni sürümle eşleşmiyor')
        if len(body.required_extensions) > 64 or any(
                not EXTENSION_RE.fullmatch(item) for item in body.required_extensions):
            raise HTTPException(422, 'Geçersiz eklenti adı')
        installed = installed_versions()
        if version not in installed:
            raise HTTPException(422, 'PHP sürümü bu sunucuda kurulu değil')
        with connect() as db:
            row = load(db, site_id)
            if not row or not visible_site(user, row):
                raise HTTPException(404, 'Site bulunamadı')
            if row['kind'] != 'php':
                raise HTTPException(422, 'Konteyner sitelerinde PHP sürümü değiştirilemez')
            if row['state'] != 'ready':
                raise HTTPException(409, 'Site hazır değil')
            if user['role'] not in ('superadmin', 'reseller'):
                raise HTTPException(403, 'PHP sürümü değişikliği yönetici veya bayi gerektirir')
            current = site_version(row)
            limits = _plan_limits(db, site_id)
            if not plan_allows(limits, version):
                raise HTTPException(422, 'Bu sürüm plan tarafından desteklenmiyor')
            busy = db.execute(
                "SELECT 1 FROM jobs WHERE site_id=%s AND status IN"
                " ('queued','running','pending','provisioning')", (site_id,)).fetchone()
            if busy:
                raise HTTPException(409, 'Site işlemi sürerken sürüm değiştirilemez')
            if current == version:
                return {'status': 'unchanged', 'php_version': current,
                        'from': current, 'to': version, 'warnings': [],
                        'extensions': extension_inventory(version)}
            try:
                target_modules = extension_inventory(version)
            except Exception:
                target_modules = []
            enabled = _enabled_names(target_modules)
            missing = sorted({item for item in body.required_extensions
                              if item.lower() not in enabled})
            drift = extension_drift(current, version)
            warnings = []
            if missing:
                warnings.append('Hedef sürümde eksik eklentiler: ' + ', '.join(missing))
            if drift['removed']:
                warnings.append('Mevcut sürümde etkin olup hedefte olmayan eklentiler: '
                                + ', '.join(drift['removed']))
            ensure_row(db, site_id, row.get('profile'))
            db.execute(
                'UPDATE site_php_settings SET php_version_previous=php_version,'
                ' php_version=%s,php_version_updated_at=now() WHERE site_id=%s',
                (version, site_id))
            job_id = job(db, site_id, user, 'running',
                         {'from': current, 'to': version})
        try:
            result = call('switch-version', site_id, timeout=180)
        except Exception:
            with connect() as db:
                db.execute(
                    'UPDATE site_php_settings SET php_version=%s,'
                    ' php_version_previous=%s,php_version_updated_at=now()'
                    ' WHERE site_id=%s AND php_version=%s',
                    (current, current, site_id, version))
                audit(db, site_id, user, current, version, 'rolled_back',
                      {'reason': 'helper failed'})
                db.execute("UPDATE jobs SET status='failed',result=%s,updated_at=now()"
                           " WHERE id=%s",
                           (json.dumps({'error': 'PHP sürümü değiştirilemedi; önceki sürüm korundu'}),
                            job_id))
            raise HTTPException(502, 'PHP sürümü değiştirilemedi; önceki sürüm korundu') from None
        with connect() as db:
            db.execute(
                "UPDATE jobs SET status='succeeded',result=%s,updated_at=now()"
                " WHERE id=%s",
                (json.dumps({'from': current, 'to': version,
                             'health': result.get('health') or {}}), job_id))
            audit(db, site_id, user, current, version, 'succeeded',
                  {'health': result.get('health') or {},
                   'warnings': warnings})
        return {
            'status': 'switched',
            'php_version': version,
            'from': current,
            'to': version,
            'handler': 'fpm',
            'health': result.get('health') or {},
            'warnings': warnings,
            'extensions': target_modules,
            'job_id': job_id,
            'rollback_notice': None,
        }

    @app.get('/admin/php/versions')
    def admin_php_versions(user=Depends(authenticate)):
        superadmin(user)
        installed = installed_versions()
        with connect() as db:
            counts = {str(row['v']): int(row['n']) for row in db.execute(
                "SELECT coalesce(php_version,'8.3') AS v,count(*)::int AS n"
                " FROM site_php_settings p JOIN sites s ON s.id=p.site_id AND s.kind='php'"
                ' GROUP BY coalesce(php_version,\'8.3\')'
            ).fetchall()}
        versions = []
        for version in SUPPORTED_ORDER:
            entry = version_entry(version, None, installed, {})
            entry.update({'pool_count': count_pools(version),
                          'site_count': counts.get(version, 0)})
            versions.append(entry)
        return {'default': DEFAULT_VERSION, 'versions': versions,
                'installed': installed, 'generated_at': _now_iso()}
