"""Node.js, Python and .NET sites: settings, start/stop, packages, environment, logs.

The root helper ``cloudpanel-node`` runs the application under PM2 as the
site's own user (docs/node-apps.md, docs/python-apps.md, docs/dotnet-apps.md).
Whoever may upload code to the site may run it here: the superadmin, the reseller and the owner customer. Installed
versions belong to the server: only the superadmin changes them.
"""
import json
import subprocess
from types import SimpleNamespace
from typing import Literal

from fastapi import Depends, HTTPException, Request
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

import dotnet_rules
import node_rules
import python_rules
from auth_2fa import safe_record
from site_commands_api import DOMAIN_SQL
from web_rules_api import UUID_RE

HELPER = '/usr/local/sbin/cloudpanel-node'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
HTTP = {'busy': 409, 'not_available': 409, 'no_project': 409, 'invalid': 422, 'no_version': 409, 'stopped': 409,
        'in_use': 409, 'failed': 409, 'vhost': 409, 'no_port': 409, 'unreadable': 409}
CUSTOMER_MB = 512                                # a customer may ask for this much, or the plan's share if larger


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Settings(Strict):
    node_major: int = Field(ge=node_rules.OLDEST, le=99)
    folder: str = Field(default='', max_length=260)
    start_kind: Literal['script', 'file', 'command']
    start_value: str = Field(min_length=1, max_length=node_rules.MAX_COMMAND)
    package_manager: Literal['npm', 'yarn', 'pnpm'] = 'npm'
    port: int = Field(ge=1, le=65535)
    instances: int = Field(default=1, ge=1, le=8)
    memory_mb: int = Field(default=512, ge=128, le=16384)


class Job(Strict):
    action: Literal['install', 'deploy', 'script', 'add', 'update', 'remove', 'command']
    value: str = Field(default='', max_length=node_rules.MAX_COMMAND)
    dev: bool = False


class PythonSettings(Strict):
    version: str = Field(pattern=r'^3\.[0-9]{1,2}$')
    folder: str = Field(default='', max_length=260)
    start_auto: bool = True
    start_kind: Literal['wsgi', 'asgi', 'file', 'command']
    start_value: str = Field(min_length=1, max_length=node_rules.MAX_COMMAND)
    port: int = Field(ge=1, le=65535)
    workers: int = Field(default=1, ge=1, le=8)
    memory_mb: int = Field(default=512, ge=128, le=16384)
    static_dir: str = Field(default='', max_length=260)
    media_dir: str = Field(default='', max_length=260)


class DotnetSettings(Strict):
    folder: str = Field(default='', max_length=260)
    start_auto: bool = True
    start_kind: Literal['dll', 'exe', 'command']
    start_value: str = Field(min_length=1, max_length=node_rules.MAX_COMMAND)
    port: int = Field(ge=1, le=65535)
    memory_mb: int = Field(default=512, ge=128, le=16384)


class Variables(Strict):
    text: str = Field(max_length=node_rules.MAX_ENV)


class Version(Strict):
    major: int = Field(ge=node_rules.OLDEST, le=99)


class PythonVersion(Strict):
    major: str = Field(pattern=r'^3\.[0-9]{1,2}$')


class DotnetVersion(Strict):
    major: str = Field(pattern=r'^([0-9]{1,2}\.0|sdk)$')


# ``source`` stands for a project in the check before the helper looks at the real one.
NODE = SimpleNamespace(
    key='node', title='Node.js', table='site_node_apps', settings=Settings, version=Version, major=int,
    check_version=lambda major: major, reserved=node_rules.RESERVED,
    check_start=node_rules.check_start, check_job=lambda job: node_rules.shell_action('npm', job.action, job.value, job.dev))
PYTHON = SimpleNamespace(
    key='python', title='Python', table='site_python_apps', settings=PythonSettings, version=PythonVersion, major=str,
    check_version=python_rules.check_version, reserved=node_rules.RESERVED,
    check_start=python_rules.check_start, check_job=lambda job: python_rules.shell_action('3.12', job.action, job.value))
DOTNET = SimpleNamespace(
    key='dotnet', title='.NET', table='site_dotnet_apps', settings=DotnetSettings, version=DotnetVersion, major=str,
    check_version=dotnet_rules.check_version, reserved=dotnet_rules.RESERVED, check_start=dotnet_rules.check_start,
    check_job=lambda job: dotnet_rules.shell_action(job.action, job.value, {'source': 'App.csproj'}))


def invoke(verb, payload=None):
    try:
        out = subprocess.run(['/usr/bin/sudo', '-n', HELPER, verb], input=json.dumps(payload or {}).encode(),
                             capture_output=True, timeout=120, check=False, env=ENV)
        data = json.loads(out.stdout or b'{}')
    except (OSError, ValueError, subprocess.SubprocessError):
        data = None
    return data if isinstance(data, dict) else {'status': 'error', 'code': 'helper_unavailable'}


def install_node(app, connect, authenticate, helper=None):
    app.state.node_helper = helper
    for runtime in (NODE, PYTHON, DOTNET):
        install_runtime(app, connect, authenticate, runtime)


def install_runtime(app, connect, authenticate, runtime):
    key, table, columns = runtime.key, runtime.table, tuple(runtime.settings.model_fields)
    base = '/domains/{domain_id}/' + key

    def call(verb, payload=None):
        out = (app.state.node_helper or invoke)(verb, payload)
        if out.get('status') != 'ok':
            raise HTTPException(HTTP.get(out.get('code'), 502), out.get('message') if out.get('code') in HTTP
                                else 'Sunucu işlemi yapamadı')
        return {key: value for key, value in out.items() if key != 'status'}

    def load(db, user, domain_id, write=False):
        row = db.execute(DOMAIN_SQL, (str(domain_id),)).fetchone() if UUID_RE.match(str(domain_id)) else None
        if not row or not (user['role'] == 'superadmin'
                           or (user['role'] == 'customer' and row['owner_user_id'] == user['id'])
                           or (user['role'] == 'reseller' and user['id'] in (row['reseller_id'], row['owner_reseller']))):
            raise HTTPException(404, 'Alan adı bulunamadı')
        if row['kind'] == 'alias' or row['site_kind'] != key:
            raise HTTPException(422, 'Bu alan adı %s sitesi değil' % runtime.title)
        if write and user.get('legacy'):
            raise HTTPException(403, 'Yetki yok')
        return row

    def settings_of(db, site_id, lock=False):
        row = db.execute('SELECT a.*,s.container_ram_mb,s.state AS site_state FROM ' + table + ' a'
                         ' JOIN sites s ON s.id=a.site_id WHERE a.site_id=%s' + (' FOR UPDATE OF a' if lock else ''),
                         (site_id,)).fetchone()
        if not row:
            raise HTTPException(409, 'Site hâlâ kuruluyor; birkaç saniye sonra yeniden deneyin')
        return row

    def memory_limit(user, row):
        return 16384 if user['role'] in ('superadmin', 'reseller') else max(CUSTOMER_MB, row['container_ram_mb'] or 0)

    def record(request, user, row, action, detail=''):
        with connect() as db:
            safe_record(db, request, key + '_app', user=user,
                        meta={'domain': row['hostname'], 'action': action, 'detail': detail})

    def rules(work, *args):
        try:
            return work(*args)
        except node_rules.NodeError as error:
            raise HTTPException(422, str(error)) from None

    @app.get(base)
    def node_app(domain_id: str, full: bool = True, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
            app_row = settings_of(db, row['site_id'])
        live = call('status', {'site': row['site_id'], 'full': full})
        return {'hostname': row['hostname'], 'settings': {name: app_row[name] for name in columns},
                'enabled': app_row['enabled'], 'memory_max': memory_limit(user, app_row), **live}

    @app.put(base)
    def save(domain_id: str, body: runtime.settings, request: Request, user=Depends(authenticate)):
        copies = getattr(body, 'instances', 1)              # each Node.js copy gets the whole limit, workers share it
        value = rules(runtime.check_start, body.start_kind, body.start_value, copies)
        rules(node_rules.check_folder, body.folder)
        if runtime is PYTHON:
            for folder in (body.static_dir, body.media_dir):
                rules(python_rules.check_public, folder)
        with connect() as db:
            row = load(db, user, domain_id, write=True)
            old = settings_of(db, row['site_id'])
        limit = max(memory_limit(user, old), old['memory_mb'])
        if body.memory_mb * copies > max(limit, old['memory_mb'] * old.get('instances', 1)):
            raise HTTPException(422, 'Planınız bu uygulamaya toplam en çok %d MB bellek veriyor' % limit)
        if body.port != old['port']:
            rules(node_rules.check_port, body.port)
            problem = call('port', {'site': row['site_id'], 'port': body.port})
            if problem.get('problem'):
                raise HTTPException(409, '%s (boş olan: %d)' % (problem['problem'], problem['free']))
        new = {**body.model_dump(), 'start_value': value}

        def store(values):
            try:
                with connect() as db:
                    db.execute('UPDATE ' + table + ' SET ' + ','.join(name + '=%s' for name in columns)
                               + ',updated_at=now() WHERE site_id=%s', (*(values[name] for name in columns), row['site_id']))
            except UniqueViolation:
                raise HTTPException(409, '%d portunu başka bir site kullanıyor' % body.port) from None
        store(new)
        try:
            call('apply', {'site': row['site_id']})
        except HTTPException:
            store(old)                                      # keep what works
            (app.state.node_helper or invoke)('apply', {'site': row['site_id']})
            raise
        record(request, user, row, 'settings', ', '.join(name for name in columns if new[name] != old[name]))
        return {'status': 'ok'}

    def turn(row, on):
        with connect() as db:
            db.execute('UPDATE ' + table + ' SET enabled=%s,updated_at=now() WHERE site_id=%s', (on, row['site_id']))

    @app.post(base + '/{verb}')
    def switch(domain_id: str, verb: Literal['start', 'stop', 'restart'], request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, write=True)
            old = settings_of(db, row['site_id'])
        if verb != 'restart':
            turn(row, verb == 'start')
        try:
            call('restart' if verb == 'restart' else 'apply', {'site': row['site_id']})
        except HTTPException:
            if verb == 'start' and not old['enabled']:      # nothing to run: it stays stopped
                turn(row, False)
            raise
        record(request, user, row, verb)
        return {'status': 'ok'}

    @app.post(base + '-jobs', status_code=202)
    def run_job(domain_id: str, body: Job, request: Request, user=Depends(authenticate)):
        _, text = rules(runtime.check_job, body)
        with connect() as db:
            row = load(db, user, domain_id, write=True)
        call('run', {'site': row['site_id'], **body.model_dump()})
        # A free command may hold a password: only the program's name is kept,
        # never the VAR=value words before it.
        program = next((word for word in text.split() if '=' not in word), '')
        record(request, user, row, body.action, program[:100] if body.action == 'command' else body.value[:100])
        return {'status': 'started'}

    @app.delete(base + '-jobs')
    def cancel_job(domain_id: str, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, write=True)
        call('cancel', {'site': row['site_id']})
        record(request, user, row, 'cancel')
        return {'status': 'ok'}

    @app.get(base + '-modules')
    def modules(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
        return call('modules', {'site': row['site_id']})

    @app.get(base + '-env')
    def variables(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, write=True)
        return call('env', {'site': row['site_id']})

    @app.put(base + '-env')
    def save_variables(domain_id: str, body: Variables, request: Request, user=Depends(authenticate)):
        names = rules(node_rules.parse_env, body.text, runtime.reserved)
        with connect() as db:
            row = load(db, user, domain_id, write=True)
        call('env-save', {'site': row['site_id'], 'text': body.text})
        record(request, user, row, 'env', '%d' % len(names))       # never names or values
        return {'status': 'ok'}

    @app.get(base + '-logs')
    def logs(domain_id: str, which: Literal['out', 'error'] = 'out', user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
        return call('logs', {'site': row['site_id'], 'which': which})

    @app.delete(base + '-logs')
    def clear_logs(domain_id: str, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, write=True)
        call('logs-clear', {'site': row['site_id']})
        record(request, user, row, 'logs-clear')
        return {'status': 'ok'}

    @app.get('/' + key + '/apps')
    def all_apps(user=Depends(authenticate)):
        """Every application the user may see, with what it uses right now."""
        if user['role'] not in ('superadmin', 'reseller'):
            raise HTTPException(403, 'Yetki yok')
        with connect() as db:
            rows = db.execute(
                'SELECT a.*,d.id AS domain_id,d.hostname,sub.id AS subscription_id,sub.owner_user_id,sub.reseller_id,'
                ' u.username AS owner,u.reseller_id AS owner_reseller FROM ' + table + ' a JOIN sites s ON s.id=a.site_id AND s.kind=%s'
                " JOIN domains d ON d.site_id::text=s.id AND d.kind<>'alias' AND d.status<>'deleted'"
                ' JOIN subscriptions sub ON sub.id=d.subscription_id LEFT JOIN users u ON u.id=sub.owner_user_id'
                ' ORDER BY d.hostname', (key,)).fetchall()
        rows = [row for row in rows if user['role'] == 'superadmin' or user['id'] in (row['reseller_id'], row['owner_reseller'])]
        live = {item['site']: item for item in call('overview', {'runtime': key}).get('apps') or []} if rows else {}
        return {'apps': [{'domain_id': str(row['domain_id']), 'hostname': str(row['hostname']), 'owner': row['owner'],
                          'subscription_id': str(row['subscription_id']), 'enabled': row['enabled'],
                          **{name: row[name] for name in columns}, 'version': row.get('version'),
                          'live': {name: value for name, value in (live.get(row['site_id']) or {}).items() if name != 'site'}}
                         for row in rows]}

    def superadmin(user):
        if user['role'] != 'superadmin' or user.get('legacy'):
            raise HTTPException(403, 'Yetki yok')

    @app.get('/' + key + '/versions')
    def versions(user=Depends(authenticate)):
        superadmin(user)
        return call('versions', {'runtime': key})

    def change_version(verb, major, request, user):
        superadmin(user)
        call('version', {'runtime': key, 'verb': verb, 'major': rules(runtime.check_version, major)})
        with connect() as db:
            safe_record(db, request, key + '_version', user=user, meta={'action': verb, 'major': major})
        return {'status': 'started'}

    @app.post('/' + key + '/versions', status_code=202)
    def install_version(body: runtime.version, request: Request, user=Depends(authenticate)):
        return change_version('install', body.major, request, user)

    @app.delete('/' + key + '/versions/{major}', status_code=202)
    def remove_version(major: runtime.major, request: Request, user=Depends(authenticate)):
        return change_version('remove', major, request, user)
