"""Changing the type of an existing address: PHP, Node.js, Python, .NET, Docker (docs/site-type-plan.md).

``GET /domains/{id}/site-type`` says what the address may become and what the
change switches off; ``POST`` writes the request and lets the root helper
``cloudpanel-site-type`` carry it out. The helper closes the request itself and
takes the site back when a step fails. The site's files are never touched.
Administrators and resellers only, as for adding a site.

Docker lies on top: ``domains.docker_mode`` is set, the site below keeps its
type, and the address answers only from the Docker application bound to it (a
"not ready" page until there is one). An application bound without the type
leaves the address to the site again when it goes.
"""
from __future__ import annotations

import json
import subprocess
from typing import Literal
from uuid import uuid4

from fastapi import Depends, HTTPException, Request
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

from auth_2fa import safe_record
from limits_core import row_limits
from provisioning import container_limits, php_settings, subscription_profile
from subscription_api import VERSION_PATTERN, count_usage, set_version, site_types
from web_rules_api import UUID_RE

HELPER = '/usr/local/sbin/cloudpanel-site-type'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
SWITCHABLE = ('php', 'node', 'python', 'dotnet')         # types the site itself can have
HTTP = {'busy': 409, 'not_available': 409, 'no_version': 409, 'no_port': 409, 'vhost': 409, 'failed': 409}
ROW_SQL = (
    'SELECT d.id,d.hostname,d.kind,d.status,d.docker_mode,x.id AS app_id,x.name AS app_name,x.state AS app_state,'
    '(SELECT c.container FROM docker_proxies c WHERE c.domain_id=d.id) AS admin_app,sub.id AS subscription_id,sub.status AS subscription_status,sub.limits,sub.addon_limits,'
    'sub.owner_user_id,sub.reseller_id,u.reseller_id AS owner_reseller,'
    's.id AS site_id,s.domain AS site_domain,s.kind AS runtime,s.state,s.profile,s.container_ram_mb,'
    'p.php_version,a.node_major,y.version AS python_version,n.site_id IS NOT NULL AS dotnet'
    ' FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id LEFT JOIN users u ON u.id=sub.owner_user_id'
    ' LEFT JOIN sites s ON s.id=d.site_id::text LEFT JOIN site_php_settings p ON p.site_id=s.id'
    " LEFT JOIN site_node_apps a ON a.site_id=s.id LEFT JOIN site_python_apps y ON y.site_id=s.id"
    ' LEFT JOIN docker_apps x ON x.domain_id=d.id'
    " LEFT JOIN site_dotnet_apps n ON n.site_id=s.id WHERE d.id=%s AND d.status<>'deleted'")


class Change(BaseModel):
    model_config = ConfigDict(extra='forbid')

    runtime: Literal['php', 'node', 'python', 'dotnet', 'docker']
    version: str | None = Field(default=None, pattern=VERSION_PATTERN)


class Bind(BaseModel):
    model_config = ConfigDict(extra='forbid')

    app_id: str = Field(min_length=36, max_length=36)
    web_port: int | None = Field(default=None, ge=1, le=65535)


def invoke(site_id, verb='switch'):
    """The helper's answer, or None while nobody can tell how it ended."""
    try:
        out = subprocess.run(['/usr/bin/sudo', '-n', HELPER, verb, site_id], capture_output=True, timeout=600,
                             check=False, env=ENV)
        data = json.loads(out.stdout or b'null')
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return data if isinstance(data, dict) else None


def install_site_type(app, connect, authenticate, helper=None):
    app.state.site_type_helper = helper
    app.state.site_docker_helper = None

    def load(db, user, domain_id, staff=True):
        row = db.execute(ROW_SQL, (str(domain_id),)).fetchone() if UUID_RE.match(str(domain_id)) else None
        if not row or not (user['role'] == 'superadmin'
                           or (user['role'] == 'customer' and row['owner_user_id'] == user['id'])
                           or (user['role'] == 'reseller' and user['id'] in (row['reseller_id'], row['owner_reseller']))):
            raise HTTPException(404, 'Alan adı bulunamadı')
        if (staff and user['role'] == 'customer') or user.get('legacy'):
            raise HTTPException(403, 'Site türünü yönetici veya bayi değiştirir')
        if row['kind'] == 'alias' or not row['site_id'] or row['site_domain'] != row['hostname']:
            raise HTTPException(422, 'Bu adresin kendi sitesi yok')
        return row

    def refusal(db, row):
        """Why the type cannot be changed right now, or None."""
        if row['runtime'] not in SWITCHABLE:
            return 'Bu sitenin türü değiştirilemez'
        if row['subscription_status'] != 'active' or row['status'] == 'suspended':
            return 'Site askıda; önce askıdan alın'
        if row['state'] != 'ready':
            return 'Site hâlâ kuruluyor'
        if row['admin_app']:
            return '%s konteyneri bu adrese bağlı; önce Docker sayfasından bağlantıyı kaldırın' % row['admin_app']
        if row['app_state'] in ('deploying', 'removing'):
            return '%s uygulamasında bir işlem sürüyor; bitince yeniden deneyin' % row['app_name']
        if db.execute("SELECT 1 FROM jobs WHERE site_id=%s AND status IN ('queued','running','pending','provisioning')",
                      (row['site_id'],)).fetchone():
            return 'Sitede başka bir işlem sürüyor; bitince yeniden deneyin'
        return None

    def shown(row):
        return 'docker' if row['docker_mode'] or row['app_id'] else row['runtime']

    def choices(db, row):
        used = count_usage(db, str(row['subscription_id']), 'apps') - (row['runtime'] != 'php')
        out = []
        for item in site_types(row_limits(row), used):
            if item['value'] in SWITCHABLE and item['value'] != shown(row):
                before = {'php': row['php_version'], 'node': str(row['node_major'] or ''), 'python': row['python_version'],
                          'dotnet': row['dotnet']}[item['value']]
                if item['value'] == row['runtime']:         # still there, below Docker
                    out.append(dict(item, versions=[before] if item['versions'] and before else [], returning=True,
                                    default=before if item['versions'] else None, allowed=True, reason=None))
                    continue
                out.append(dict(item, default=before if before in item['versions'] else item['default'], returning=bool(before)))
        if shown(row) != 'docker':
            reason = 'Bu planda Docker uygulaması hakkı yok' if row_limits(row).get('max_containers') == 0 else None
            out.append({'value': 'docker', 'versions': [], 'default': None, 'returning': False, 'reason': reason, 'allowed': reason is None})
        return out

    def set_docker(row, mode, app_id=None, web_port=None):
        """Docker's place on the address, in the registry only."""
        with connect() as db:
            db.execute('UPDATE domains SET docker_mode=%s,updated_at=now() WHERE id=%s', (mode, str(row['id'])))
            if app_id is None:
                db.execute('UPDATE docker_apps SET domain_id=NULL,updated_at=now() WHERE domain_id=%s', (str(row['id']),))
            else:
                db.execute('UPDATE docker_apps SET domain_id=%s,web_port=coalesce(%s,web_port),updated_at=now() WHERE id=%s',
                           (str(row['id']), web_port, app_id))

    def publish(row):
        """nginx, the site's own application and its workers follow the registry."""
        out = (app.state.site_docker_helper or (lambda site_id: invoke(site_id, 'docker')))(row['site_id'])
        return out or {'status': 'error', 'message': 'sunucudan cevap alınamadı'}

    def move(row, *place):
        """Put Docker there and publish it; back to where it was when that fails."""
        set_docker(row, *place)
        out = publish(row)
        if out.get('status') != 'ok':
            set_docker(row, row['docker_mode'], row['app_id'])
            publish(row)
        return out

    def finish(request, user, row, target, version, out):
        with connect() as db:
            safe_record(db, request, 'site_type', user=user, meta={
                'domain': row['hostname'], 'from': shown(row), 'to': target, 'version': version,
                'result': 'ok' if out.get('status') == 'ok' else 'failed'})
        if out.get('status') != 'ok':
            raise HTTPException(HTTP.get(out.get('code'), 502), 'Tür değiştirilemedi, site eski halinde: %s'
                                % (out.get('message') or 'sunucu işlemi yapamadı'))
        return {'status': 'ok', 'runtime': target, 'version': version}

    @app.post('/domains/{domain_id}/docker-app')
    def bind_app(domain_id: str, body: Bind, request: Request, user=Depends(authenticate)):
        """An application that already runs answers this address from now on."""
        with connect() as db:
            row = load(db, user, domain_id, staff=False)
            reason = refusal(db, row)
            if reason:
                raise HTTPException(409, reason)
            if row['app_id']:
                raise HTTPException(409, 'Bu adrese zaten %s uygulaması bağlı' % row['app_name'])
            found = db.execute('SELECT id,name,state,domain_id,web_port,ports FROM docker_apps WHERE id=%s AND subscription_id=%s',
                               (body.app_id, str(row['subscription_id']))).fetchone() if UUID_RE.match(body.app_id) else None
            if not found:
                raise HTTPException(404, 'Uygulama bulunamadı')
            if found['state'] != 'ready':
                raise HTTPException(409, 'Uygulama hazır değil; kurulumu bitince yeniden deneyin')
            if found['domain_id']:
                raise HTTPException(409, 'Bu uygulama başka bir adrese bağlı')
            ports = [port['container'] for port in found['ports'] if port['proto'] == 'tcp']
            port = body.web_port or (found['web_port'] if found['web_port'] in ports else ports[0] if len(ports) == 1 else None)
            if port not in ports:
                raise HTTPException(422, 'Uygulamanın web portunu seçin' if ports else 'Uygulamanın portu yok; önce ayarlarından bir port ekleyin')
        out = move(row, row['docker_mode'], str(found['id']), port)
        with connect() as db:
            safe_record(db, request, 'docker_app_bind', user=user, meta={
                'domain': row['hostname'], 'app_id': str(found['id']), 'result': 'ok' if out.get('status') == 'ok' else 'failed'})
        if out.get('status') != 'ok':
            raise HTTPException(502, 'Uygulama bağlanamadı: %s' % (out.get('message') or 'sunucu işlemi yapamadı'))
        return {'status': 'ok', 'app': found['name']}

    @app.get('/domains/{domain_id}/site-type')
    def site_type(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
            affected = db.execute(
                'SELECT (SELECT count(*)::int FROM site_cron_jobs j WHERE j.site_id=s.id AND j.enabled) AS cron,'
                ' (SELECT count(*)::int FROM site_workers w WHERE w.site_id=s.id AND w.enabled) AS workers,'
                ' EXISTS(SELECT 1 FROM git_connections g WHERE g.site_id=s.id) AS git,'
                " (s.active_release IS NOT NULL) AS release,coalesce(r.workdir,'') AS workdir,"
                " (coalesce(r.rewrite,'')<>'') AS rewrite,"
                " (SELECT count(*)::int FROM site_databases b WHERE b.site_id=s.id AND b.status='ready') AS databases"
                ' FROM sites s LEFT JOIN domain_web_rules r ON r.domain_id=%s WHERE s.id=%s',
                (str(row['id']), row['site_id'])).fetchone()
            last = db.execute('SELECT status,message,to_kind FROM site_type_switches WHERE site_id=%s ORDER BY id DESC LIMIT 1',
                              (row['site_id'],)).fetchone()
            return {'hostname': row['hostname'], 'runtime': shown(row), 'base': row['runtime'], 'docker_app': row['app_name'], 'blocked': refusal(db, row),
                    'types': choices(db, row), 'affected': dict(affected), 'last': dict(last) if last else None}

    @app.post('/domains/{domain_id}/site-type')
    def change_type(domain_id: str, body: Change, request: Request, user=Depends(authenticate)):
        try:
            with connect() as db:
                row = load(db, user, domain_id)
                db.execute('SELECT 1 FROM sites WHERE id=%s FOR UPDATE', (row['site_id'],))
                reason = refusal(db, row)
                if reason:
                    raise HTTPException(409, reason)
                if body.runtime == shown(row):
                    raise HTTPException(422, 'Site zaten bu türde')
                choice = next(item for item in choices(db, row) if item['value'] == body.runtime)
                if not choice['allowed']:
                    raise HTTPException(409, choice['reason'])
                light = body.runtime in ('docker', row['runtime'])  # nothing changes below Docker
                if not light:
                    version = body.version or choice['default'] or ''
                    if not version and body.runtime != 'dotnet':           # a .NET project names its version itself
                        raise HTTPException(409, 'Sunucuda bu tür için kurulu bir sürüm yok')
                    values = subscription_profile(db, row['subscription_id'], row['profile'] or 'micro')
                    if body.runtime == 'php':
                        policy = php_settings(values)
                        db.execute('INSERT INTO site_php_settings(site_id,%s) VALUES(%%s%s) ON CONFLICT (site_id) DO NOTHING'
                                   % (','.join(policy), ',%s' * len(policy)), (row['site_id'], *policy.values()))
                    elif row['container_ram_mb'] is None:
                        db.execute('UPDATE sites SET container_ram_mb=%s,container_cpu_millis=%s WHERE id=%s',
                                   (*container_limits(values), row['site_id']))
                    set_version(db, row['site_id'], body.runtime, version, row_limits(row))
                    actor = user.get('id')
                    db.execute('INSERT INTO site_type_switches(site_id,from_kind,to_kind,version,actor_id) VALUES(%s,%s,%s,%s,%s)',
                               (row['site_id'], row['runtime'], body.runtime, version or None, actor))
                    db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id) VALUES(%s,'switch-site-type','running',%s,%s)",
                               (str(uuid4()), actor, row['site_id']))
        except UniqueViolation:
            raise HTTPException(409, 'Sitede başka bir işlem sürüyor; bitince yeniden deneyin') from None
        if light:
            return finish(request, user, row, body.runtime, body.version or choice['default'] or '',
                          move(row, body.runtime == 'docker'))
        covered = shown(row) == 'docker'
        if covered:                                         # the helper refuses an address Docker holds
            set_docker(row, False)
        out = (app.state.site_type_helper or invoke)(row['site_id'])
        done = bool(out) and out.get('status') == 'ok'
        if covered:                                         # until here nginx still showed Docker
            if not done:
                set_docker(row, row['docker_mode'], row['app_id'])
            published = publish(row).get('status') == 'ok'
        with connect() as db:
            safe_record(db, request, 'site_type', user=user, meta={
                'domain': row['hostname'], 'from': shown(row), 'to': body.runtime, 'version': version,
                'result': 'ok' if done else 'failed'})
        if out is None:
            raise HTTPException(502, 'Sonuç alınamadı; birkaç dakika içinde sayfayı yenileyip site türünü kontrol edin')
        if not done:
            raise HTTPException(HTTP.get(out.get('code'), 502), 'Tür değiştirilemedi, site eski halinde: %s'
                                % (out.get('message') or 'sunucu işlemi yapamadı'))
        secrets = getattr(app.state, 'git_secrets', None)
        if secrets is not None:                             # the helper removed the connection itself
            secrets.delete(row['site_id'])
        if covered and not published:
            raise HTTPException(502, 'Tür değişti ama adres henüz güncellenemedi; birkaç dakika içinde kendiliğinden düzelir')
        return {'status': 'ok', 'runtime': body.runtime, 'version': version}
