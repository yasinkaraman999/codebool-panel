"""Server-wide Docker page of the superadmin (docs/docker-manager.md).

A thin layer: who may ask, what is written to the audit log and which work
runs in the background. Every value is checked by the root helper
``cloudpanel-docker-admin``; the API never talks to Docker.
"""
from __future__ import annotations

import itertools
import json
import subprocess
import threading
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

from fastapi import Body, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from auth_2fa import safe_record
from dns_api import load_dns_config
from docker_access import diagnose
from docker_apps_api import ENV, UUID_RE
from docker_templates import CATEGORIES, TEMPLATES

HELPER = '/usr/local/sbin/cloudpanel-docker-admin'
READ = ('overview', 'containers', 'images', 'archives', 'networks', 'volumes', 'registries', 'compose', 'settings')
# Answers that only show something: no audit entry.
SHOW = ('container-inspect', 'container-logs', 'compose-read', 'compose-logs')
QUICK = ('container-action', 'container-remove', 'container-rename', 'container-update', 'container-exec',
         'container-network', 'containers-prune', 'image-remove', 'image-tag', 'archive-remove', 'network-create',
         'network-remove', 'networks-prune', 'volume-create', 'volume-remove', 'registry-add', 'registry-remove',
         'settings-save')
SLOW = {'container-create': 'Konteyner kurulumu', 'container-commit': 'Konteynerden imaj', 'image-pull': 'İmaj indirme',
        'image-push': 'İmaj gönderme', 'image-save': 'İmaj dışa aktarma', 'image-load': 'İmaj içe aktarma',
        'image-build': 'İmaj derleme', 'images-prune': 'İmaj temizliği', 'compose-save': 'Compose kaydı',
        'compose-action': 'Compose işlemi', 'compose-remove': 'Compose silme', 'service': 'Docker servisi'}
HTTP = {'invalid': 422, 'not_found': 404, 'busy': 409, 'conflict': 409, 'start_failed': 409, 'disk': 409,
        'helper_unavailable': 503, 'timeout': 504}


class ProxyIn(BaseModel):
    model_config = ConfigDict(extra='forbid')
    domain_id: str = Field(min_length=36, max_length=36)
    container: str = Field(min_length=1, max_length=128)
    host_port: int = Field(ge=1024, le=65535)


def invoke(verb, payload=None, timeout=1800):
    try:
        result = subprocess.run(['/usr/bin/sudo', '-n', HELPER, verb], input=json.dumps(payload or {}).encode(),
                                capture_output=True, timeout=timeout, check=False, env=ENV)
        return json.loads(result.stdout or b'{}')
    except (OSError, ValueError, subprocess.SubprocessError):
        return {'status': 'error', 'code': 'helper_unavailable', 'message': 'Docker yardımcısına ulaşılamadı'}


def install_docker_admin(app, connect, authenticate, helper=None):
    pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix='docker-admin')
    app.state.docker_admin_helper = helper
    tasks, numbers, guard = {}, itertools.count(1), threading.Lock()

    def admin(user=Depends(authenticate)):
        if user['role'] != 'superadmin' or user.get('legacy'):
            raise HTTPException(403, 'Bu sayfa yalnız süper yöneticiye açıktır')
        return user

    def call(verb, payload=None, timeout=120):
        data = (app.state.docker_admin_helper or invoke)(verb, payload, timeout)
        if not isinstance(data, dict) or data.get('status') != 'ok':
            data = data if isinstance(data, dict) else {}
            raise HTTPException(HTTP.get(data.get('code'), 502),
                                str(data.get('message') or 'Docker işlemi tamamlanamadı')[:1800])
        data.pop('status')
        return data

    def label(payload):
        return next((str(payload[key])[:200] for key in ('name', 'image', 'id', 'file', 'host', 'action')
                     if payload.get(key)), '')

    def work(task, verb, payload, bind=None):
        try:
            before = names() if verb == 'compose-remove' else None
            data = call(verb, payload, 1800)
            if before:
                forget_proxies(before)
            if bind:
                try:
                    save_proxy(*bind)
                except HTTPException as error:
                    raise HTTPException(409, 'Konteyner kuruldu ama alan adı bağlanamadı: ' + error.detail) from None
            task.update(state='done', text=str(data.get('text') or '')[-4000:])
        except HTTPException as error:
            task.update(state='failed', text=error.detail)
        except Exception:  # noqa: BLE001 - the task must reach a final state
            task.update(state='failed', text='İşlem tamamlanamadı')
        task['finished_at'] = datetime.now(timezone.utc).isoformat()

    @app.get('/docker-admin/tasks')
    def list_tasks(user=Depends(admin)):
        with guard:
            return {'tasks': [dict(task) for task in reversed(tasks.values())]}

    @app.get('/docker-admin/templates')
    def templates(user=Depends(admin)):
        return {'templates': TEMPLATES, 'categories': CATEGORIES}

    @app.get('/docker-admin/proxies')
    def proxies(user=Depends(admin)):
        with connect() as db:
            rows = db.execute('SELECT p.domain_id::text,p.container,p.host_port,d.hostname::text FROM docker_proxies p'
                              ' JOIN domains d ON d.id=p.domain_id ORDER BY d.hostname').fetchall()
            domains = db.execute('SELECT d.id::text,d.hostname::text,d.kind,d.subscription_id::text,coalesce(a.name,p.container) AS used_by'
                                 ' FROM domains d LEFT JOIN docker_apps a ON a.domain_id=d.id'
                                 " LEFT JOIN docker_proxies p ON p.domain_id=d.id WHERE d.status<>'deleted'"
                                 " AND d.kind<>'alias' AND d.site_id IS NOT NULL ORDER BY d.hostname").fetchall()
        return {'proxies': [dict(row) for row in rows], 'domains': [dict(row) for row in domains]}

    def name_owners(items):
        """A person knows the domain or the application, not katman-<id>."""
        with connect() as db:
            sites = {row['id']: row['hostname'] for row in db.execute(
                "SELECT site_id::text AS id,min(hostname::text) AS hostname FROM domains WHERE status<>'deleted'"
                " AND kind<>'alias' AND site_id IS NOT NULL GROUP BY site_id").fetchall()}
            apps = {row['id']: row['name'] for row in db.execute(
                'SELECT id::text,name FROM docker_apps').fetchall()}
            bound = db.execute('SELECT p.domain_id::text,p.container,p.host_port,d.hostname::text FROM docker_proxies p'
                               ' JOIN domains d ON d.id=p.domain_id ORDER BY d.hostname').fetchall()
            app_hosts = {row['id']: row['hostname'] for row in db.execute(
                'SELECT a.id::text,d.hostname::text FROM docker_apps a JOIN domains d ON d.id=a.domain_id').fetchall()}
        for item in items:
            who = item['owner']
            item['hostnames'] = [{'domain_id': row['domain_id'], 'hostname': row['hostname'], 'host_port': row['host_port']}
                                 for row in bound if row['container'] == item['name']]
            if who['kind'] in ('site', 'app'):
                match = UUID_RE.match(who.get('id') or '')
                raw = item['name'].split('-', 1)[-1]
                key = who['id'] if match else '-'.join((raw[:8], raw[8:12], raw[12:16], raw[16:20], raw[20:]))
                who['id'], who['label'] = key, (sites if who['kind'] == 'site' else apps).get(key)
                if who['kind'] == 'app' and key in app_hosts:
                    item['hostnames'] = [{'hostname': app_hosts[key]}]

    def apply_proxies():
        from docker_apps_api import invoke as apps
        result = (app.state.docker_apps_helper or apps)('reconcile', None, None, 120)
        errors = result.get('errors') if isinstance(result, dict) else None
        if not isinstance(result, dict) or result.get('status') != 'ok' or errors:
            raise HTTPException(502, 'Kayıt yapıldı ama nginx güncellenemedi; bir dakika içinde yeniden denenecek. '
                                + '; '.join(errors or [])[:300])

    def bindable(db, domain_id):
        domain = (db.execute("SELECT 1 FROM domains WHERE id=%s AND status<>'deleted' AND kind<>'alias'"
                             ' AND site_id IS NOT NULL', (domain_id,)).fetchone()
                  if UUID_RE.match(str(domain_id)) else None)
        if not domain:
            raise HTTPException(404, 'Alan adı bulunamadı')
        if db.execute('SELECT 1 FROM docker_apps WHERE domain_id=%s', (domain_id,)).fetchone():
            raise HTTPException(409, 'Bu alan adı bir abonelik uygulamasına bağlı')

    def names():
        return {item['name'] for item in call('containers')['containers']}

    def forget_proxies(before):
        """The address of a container this call deleted goes back to its site."""
        lost = sorted(before - names())
        with connect() as db:
            gone = db.execute('DELETE FROM docker_proxies WHERE container=ANY(%s) RETURNING 1', (lost,)).fetchall()
        if gone:
            apply_proxies()

    def save_proxy(domain_id, container, host_port):
        ports = {int(port['host']) for item in call('containers')['containers']
                 if item['name'] == container and item['owner']['kind'] in ('free', 'compose')
                 for port in item['ports'] if port['container'].endswith('/tcp') and str(port['host']).isdigit()}
        if host_port not in ports:
            raise HTTPException(422, 'Bu port seçilen konteynerde açık değil')
        with connect() as db:
            bindable(db, domain_id)
            db.execute('INSERT INTO docker_proxies(domain_id,container,host_port) VALUES(%s,%s,%s) ON CONFLICT'
                       ' (domain_id) DO UPDATE SET container=excluded.container,host_port=excluded.host_port',
                       (domain_id, container, host_port))
        apply_proxies()

    @app.post('/docker-admin/proxies')
    def add_proxy(body: ProxyIn, request: Request, user=Depends(admin)):
        save_proxy(body.domain_id, body.container, body.host_port)
        with connect() as db:
            safe_record(db, request, 'docker_proxy_add', user=user, meta=body.model_dump())
        return {'status': 'ok'}

    @app.get('/docker-admin/check/{domain_id}')
    def check_access(domain_id: str, user=Depends(admin)):
        with connect() as db:
            row = (db.execute('SELECT d.hostname::text,p.host_port FROM docker_proxies p JOIN domains d ON d.id=p.domain_id'
                              ' WHERE p.domain_id=%s', (domain_id,)).fetchone() if UUID_RE.match(domain_id) else None)
        if not row:
            raise HTTPException(404, 'Alan adı bulunamadı')
        return {'steps': diagnose(row['hostname'], row['host_port'], load_dns_config()['public_ip'])}

    @app.delete('/docker-admin/proxies/{domain_id}')
    def remove_proxy(domain_id: str, request: Request, user=Depends(admin)):
        if not UUID_RE.match(domain_id):
            raise HTTPException(404, 'Alan adı bulunamadı')
        with connect() as db:
            db.execute('DELETE FROM docker_proxies WHERE domain_id=%s', (domain_id,))
            safe_record(db, request, 'docker_proxy_remove', user=user, meta={'domain_id': domain_id})
        apply_proxies()
        return {'status': 'ok'}

    @app.get('/docker-admin/{verb}')
    def read(verb: str, user=Depends(admin)):
        if verb not in READ:
            raise HTTPException(404, 'Bulunamadı')
        data = call(verb)
        if verb == 'containers':
            name_owners(data['containers'])
            data['server_ip'] = load_dns_config()['public_ip']
        return data

    @app.post('/docker-admin/{verb}')
    def act(verb: str, request: Request, payload: dict = Body(default_factory=dict), user=Depends(admin)):
        if verb not in SHOW and verb not in QUICK and verb not in SLOW:
            raise HTTPException(404, 'Bulunamadı')
        bind = None
        if verb == 'container-create' and payload.get('domain_id'):
            bind = (payload.pop('domain_id'), payload.get('name'), payload.pop('domain_port', None))
            if not any(isinstance(p, dict) and p.get('host') == bind[2] and p.get('proto', 'tcp') == 'tcp'
                       for p in payload.get('ports') or []):
                raise HTTPException(422, 'Alan adı bağlamak için konteynere bir TCP portu ekleyin')
            with connect() as db:
                bindable(db, bind[0])
        old = ''
        if verb == 'container-rename':
            old = next((item['name'] for item in call('containers')['containers']
                        if payload.get('id') in (item['id'], item['name'])), '')
        if verb not in SHOW:
            with connect() as db:
                # Names only: values may hold passwords, scripts may hold secrets.
                safe_record(db, request, 'docker_admin_' + verb.replace('-', '_'), user=user,
                            meta={'target': label(payload), 'action': str(payload.get('action') or '')[:20]})
        if verb not in SLOW:
            before = names() if verb in ('container-remove', 'containers-prune') else None
            data = call(verb, payload)
            if verb == 'container-rename' and old:
                with connect() as db:
                    db.execute('UPDATE docker_proxies SET container=%s WHERE container=%s', (payload['name'], old))
            if before:
                forget_proxies(before)
            return data
        with guard:
            if sum(task['state'] == 'running' for task in tasks.values()) >= 6:
                raise HTTPException(409, 'Çok sayıda işlem sürüyor; bitmesini bekleyin')
            task = {'id': next(numbers), 'verb': verb, 'title': SLOW[verb], 'target': label(payload),
                    'state': 'running', 'text': '', 'finished_at': None,
                    'started_at': datetime.now(timezone.utc).isoformat()}
            tasks[task['id']] = task
            for old in [key for key, item in tasks.items() if item['state'] != 'running'][:-20]:
                del tasks[old]
        pool.submit(work, task, verb, payload, bind)
        return {'task': dict(task)}
