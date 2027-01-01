"""Commands (Composer, Artisan) and always-running jobs of a PHP site.

The root helper ``cloudpanel-tasks`` runs them as the site's own user in a
sandbox (docs/site-commands.md). Whoever may upload PHP files to the site may
run its code here: the superadmin, the reseller and the owner customer.
"""
from __future__ import annotations

import json
import subprocess
from typing import Literal

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

import site_commands
from auth_2fa import safe_record
from web_rules_api import UUID_RE

HELPER = '/usr/local/sbin/cloudpanel-tasks'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
WORKER_LIMIT = 5
HTTP = {'busy': 409, 'not_available': 409, 'release': 409, 'no_project': 422, 'invalid': 422, 'no_php': 409}
DOMAIN_SQL = (
    'SELECT d.id,d.hostname,d.kind,d.site_id::text AS site_id,s.kind AS site_kind,sub.owner_user_id,sub.reseller_id,'
    ' u.reseller_id AS owner_reseller FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id'
    ' LEFT JOIN sites s ON s.id=d.site_id::text LEFT JOIN users u ON u.id=sub.owner_user_id'
    " WHERE d.id=%s AND d.status<>'deleted'")


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Command(Strict):
    tool: Literal['composer', 'artisan', 'php']
    args: str = Field(min_length=1, max_length=site_commands.MAX_TEXT)
    folder: str = Field(default='', max_length=200)


class Worker(Strict):
    tool: Literal['artisan', 'php'] = 'artisan'
    args: str = Field(min_length=1, max_length=site_commands.MAX_TEXT)
    folder: str = Field(default='', max_length=200)
    processes: int = Field(default=1, ge=1, le=4)


class WorkerChange(Strict):
    enabled: bool | None = None
    processes: int | None = Field(default=None, ge=1, le=4)


def invoke(verb, payload=None):
    try:
        out = subprocess.run(['/usr/bin/sudo', '-n', HELPER, verb], input=json.dumps(payload or {}).encode(),
                             capture_output=True, timeout=170, check=False, env=ENV)
        data = json.loads(out.stdout or b'{}')
    except (OSError, ValueError, subprocess.SubprocessError):
        data = None
    return data if isinstance(data, dict) else {'status': 'error', 'code': 'helper_unavailable'}


def install_site_commands(app, connect, authenticate, helper=None):
    app.state.tasks_helper = helper

    def call(verb, payload=None):
        out = (app.state.tasks_helper or invoke)(verb, payload)
        if out.get('status') != 'ok':
            raise HTTPException(HTTP.get(out.get('code'), 502), out.get('message') if out.get('code') in HTTP
                                else 'Sunucu komutu çalıştıramadı')
        return out

    def load(db, user, domain_id, write=False):
        row = db.execute(DOMAIN_SQL, (str(domain_id),)).fetchone() if UUID_RE.match(str(domain_id)) else None
        if not row or not (user['role'] == 'superadmin'
                           or (user['role'] == 'customer' and row['owner_user_id'] == user['id'])
                           or (user['role'] == 'reseller' and user['id'] in (row['reseller_id'], row['owner_reseller']))):
            raise HTTPException(404, 'Alan adı bulunamadı')
        if write:
            if user.get('legacy'):
                raise HTTPException(403, 'Yetki yok')
            if row['kind'] == 'alias' or row['site_kind'] != 'php':
                raise HTTPException(422, 'Komutlar yalnız PHP sitelerinde çalışır')
        return row

    def parsed(body):
        try:
            args = site_commands.parse(body.tool, body.args)
        except site_commands.CommandError as error:
            raise HTTPException(422, str(error)) from None
        if not site_commands.FOLDER_RE.match(body.folder):
            raise HTTPException(422, 'Klasör geçersiz')
        return args

    def record(request, user, row, action, detail):
        # Only the command's name: its arguments may hold a password.
        with connect() as db:
            safe_record(db, request, 'site_command', user=user,
                        meta={'domain': row['hostname'], 'action': action, 'command': detail})

    @app.get('/domains/{domain_id}/commands')
    def commands(domain_id: str, full: bool = True, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
            supported = row['kind'] != 'alias' and row['site_kind'] == 'php'
            workers = db.execute('SELECT id,tool,args,folder,processes,enabled FROM site_workers WHERE site_id=%s'
                                 ' ORDER BY created_at', (row['site_id'],)).fetchall() if supported else []
        if not supported:
            return {'supported': False}
        live = call('status', {'site': row['site_id'], 'folders': full})
        states = {item['id']: item for item in live.get('workers') or []}
        out = {'supported': True, 'hostname': row['hostname'], 'run': live.get('run'), 'worker_limit': WORKER_LIMIT,
               'workers': [dict(item, id=str(item['id']), live=(states.get(str(item['id'])) or {}).get('processes') or [],
                                log=(states.get(str(item['id'])) or {}).get('log') or '') for item in workers]}
        if full:
            out.update(folders=live.get('folders') or [], version=live.get('version'),
                       release=bool(live.get('release')), message=live.get('message'))
        return out

    @app.post('/domains/{domain_id}/commands', status_code=202)
    def run_command(domain_id: str, body: Command, request: Request, user=Depends(authenticate)):
        args = parsed(body)
        with connect() as db:
            row = load(db, user, domain_id, write=True)
        call('start', {'site': row['site_id'], 'tool': body.tool, 'args': body.args, 'folder': body.folder})
        record(request, user, row, 'run', body.tool + ' ' + args[0][:80])
        return {'status': 'started'}

    @app.delete('/domains/{domain_id}/commands')
    def stop_command(domain_id: str, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, write=True)
        call('stop', {'site': row['site_id']})
        record(request, user, row, 'stop', '')
        return {'status': 'ok'}

    def apply(worker_id=None):
        """The reason this worker cannot run, or None."""
        out = call('apply')
        return next((item['message'] for item in out.get('failed') or [] if item.get('id') == worker_id), None)

    @app.post('/domains/{domain_id}/workers', status_code=201)
    def add_worker(domain_id: str, body: Worker, request: Request, user=Depends(authenticate)):
        args = parsed(body)
        with connect() as db:
            row = load(db, user, domain_id, write=True)
            db.execute('SELECT 1 FROM sites WHERE id=%s FOR UPDATE', (row['site_id'],))
            if db.execute('SELECT count(*)::int AS n FROM site_workers WHERE site_id=%s',
                          (row['site_id'],)).fetchone()['n'] >= WORKER_LIMIT:
                raise HTTPException(409, 'Bir sitede en çok %d sürekli iş olabilir' % WORKER_LIMIT)
            made = str(db.execute('INSERT INTO site_workers(site_id,tool,args,folder,processes) VALUES(%s,%s,%s,%s,%s)'
                                  ' RETURNING id', (row['site_id'], body.tool, body.args.strip(), body.folder,
                                                    body.processes)).fetchone()['id'])
        reason = apply(made)
        if reason:
            with connect() as db:
                db.execute('DELETE FROM site_workers WHERE id=%s', (made,))
            raise HTTPException(422, reason)
        record(request, user, row, 'worker_add', body.tool + ' ' + args[0][:80])
        return {'id': made}

    def worker(db, row, worker_id):
        found = db.execute('SELECT * FROM site_workers WHERE id=%s AND site_id=%s FOR UPDATE',
                           (str(worker_id), row['site_id'])).fetchone() if UUID_RE.match(str(worker_id)) else None
        if not found:
            raise HTTPException(404, 'İş bulunamadı')
        return found

    @app.patch('/domains/{domain_id}/workers/{worker_id}')
    def change_worker(domain_id: str, worker_id: str, body: WorkerChange, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, write=True)
            item = worker(db, row, worker_id)
            db.execute('UPDATE site_workers SET enabled=coalesce(%s,enabled),processes=coalesce(%s,processes) WHERE id=%s',
                       (body.enabled, body.processes, item['id']))
        reason = apply(str(item['id']))
        record(request, user, row, 'worker_change', item['tool'])
        if reason:
            raise HTTPException(422, reason)
        return {'status': 'ok'}

    @app.post('/domains/{domain_id}/workers/{worker_id}/restart')
    def restart_worker(domain_id: str, worker_id: str, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, write=True)
            item = worker(db, row, worker_id)
        call('restart', {'site': row['site_id'], 'worker': str(item['id'])})
        record(request, user, row, 'worker_restart', item['tool'])
        return {'status': 'ok'}

    @app.delete('/domains/{domain_id}/workers/{worker_id}')
    def delete_worker(domain_id: str, worker_id: str, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, write=True)
            item = worker(db, row, worker_id)
            db.execute('DELETE FROM site_workers WHERE id=%s', (item['id'],))
        apply()
        record(request, user, row, 'worker_delete', item['tool'])
        return {'status': 'ok'}
