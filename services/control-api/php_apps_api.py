"""WordPress or Laravel into the empty folder of a PHP site (docs/php-apps.md).

The choice comes with a new address (``app`` in the create calls of
``subscription_api``) or later from the page of the site (``POST
/domains/{id}/php-app``). Either way it is one row in ``site_php_apps``; a
thread waits for the site, creates the database and lets the root helper
``cloudpanel-tasks install`` do the work. The helper runs in a systemd unit of
its own, so an installation goes on while the panel restarts.

The WordPress administrator's password is never kept: showing it means setting a
new one. Administrators and resellers only, as for adding a site.
"""
from __future__ import annotations

import http.client
import json
import logging
import re
import secrets
import socket
import ssl
import threading
import time
from types import SimpleNamespace
from typing import Literal
from uuid import uuid4

from fastapi import Depends, HTTPException, Request
from psycopg import OperationalError
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

import site_commands_api
from auth_2fa import safe_record
from resource_quota import new_database_error
from web_rules_api import UUID_RE
from wordpress_api import (ADMIN_RE, EMAIL_RE, LOCALE_RE, WORDPRESS_CORE, WpError, _db_ok, _default_database_helper,
                           generate_password, invoke_wp_helper)

log = logging.getLogger('cloudpanel.php_apps')
TITLES = {'wordpress': 'WordPress', 'laravel': 'Laravel'}
# Composer refuses the Laravel versions that older PHP versions could run: they get no security fixes.
LARAVEL_PHP = (8, 2)
SITE_SECONDS = 900
RUN_SECONDS = 2100
BUSY = "status IN ('queued','running','pending','provisioning')"
ROW_SQL = (
    'SELECT d.id,d.hostname,d.kind,d.status,sub.id AS subscription_id,sub.status AS subscription_status,'
    'sub.owner_user_id,sub.reseller_id,u.reseller_id AS owner_reseller,'
    's.id AS site_id,s.domain AS site_domain,s.kind AS runtime,s.state,s.active_release,p.php_version'
    ' FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id LEFT JOIN users u ON u.id=sub.owner_user_id'
    ' LEFT JOIN sites s ON s.id=d.site_id::text LEFT JOIN site_php_settings p ON p.site_id=s.id'
    " WHERE d.id=%s AND d.status<>'deleted'")


class PhpAppIn(BaseModel):
    model_config = ConfigDict(extra='forbid')

    app: Literal['wordpress', 'laravel']
    title: str = Field(default='', max_length=200)
    admin_user: str = Field(default='', max_length=60)
    admin_email: str = Field(default='', max_length=254)
    locale: str = Field(default='tr_TR', max_length=12)


class Stopped(Exception):
    """The installation ends here; the text is for the person who asked for it."""


def options(body, hostname):
    """What is stored of the request, checked."""
    if body.app == 'laravel':
        return {}
    title, user, email = body.title.strip() or hostname, body.admin_user.strip(), body.admin_email.strip()
    if re.search(r'[\x00-\x1f\x7f]', title):
        raise HTTPException(422, 'WordPress site başlığında geçersiz karakter var')
    if not ADMIN_RE.match(user):
        raise HTTPException(422, 'WordPress yönetici adı en çok 60 karakter olur; harf, rakam ve . _ @ - kullanılır')
    if not EMAIL_RE.match(email):
        raise HTTPException(422, 'WordPress yöneticisinin e-posta adresi geçersiz')
    if not LOCALE_RE.match(body.locale):
        raise HTTPException(422, 'WordPress dili geçersiz')
    return {'title': title, 'admin_user': user, 'admin_email': email, 'locale': body.locale}


def queue(db, site_id, subscription_id, body, actor):
    """Checks the choice for this site and writes the request, in the caller's transaction."""
    from db_api import MAX_DATABASES_PER_SITE               # it imports subscription_api, which imports this module
    row = db.execute('SELECT s.kind,s.domain,p.php_version FROM sites s LEFT JOIN site_php_settings p ON p.site_id=s.id WHERE s.id=%s',
                     (site_id,)).fetchone()
    if not row or row['kind'] != 'php':
        raise HTTPException(422, '%s yalnız PHP sitesine kurulur' % TITLES[body.app])
    values = options(body, row['domain'])
    version = row['php_version'] or '8.3'
    if body.app == 'laravel' and tuple(int(part) for part in version.split('.')) < LARAVEL_PHP:
        raise HTTPException(422, 'Laravel için PHP %d.%d ya da üstü gerekir; bu sitede PHP %s seçili' % (*LARAVEL_PHP, version))
    reason = new_database_error(db, subscription_id)
    if not reason and db.execute("SELECT count(*) AS n FROM site_databases WHERE site_id=%s AND status<>'deleted'",
                                 (site_id,)).fetchone()['n'] >= MAX_DATABASES_PER_SITE:
        reason = 'Bu sitede en çok %d veritabanı olabilir' % MAX_DATABASES_PER_SITE
    if reason:
        raise HTTPException(409, '%s veritabanı ister. %s' % (TITLES[body.app], reason))
    db.execute("INSERT INTO site_php_apps(site_id,app,options,actor_id) VALUES(%s,%s,%s,%s) ON CONFLICT (site_id) DO UPDATE"
               " SET app=EXCLUDED.app,options=EXCLUDED.options,actor_id=EXCLUDED.actor_id,status='waiting',database='',"
               " version='',message='',updated_at=now()", (site_id, body.app, json.dumps(values), actor))


def probe(hostname):
    """HTTP status of the new site, asked on this server; None when nothing answers."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE                     # the certificate of a new address may still be coming
    try:
        with socket.create_connection(('127.0.0.1', 443), timeout=15) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as secure:
                secure.settimeout(20)
                secure.sendall(('GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: panel\r\nConnection: close\r\n\r\n' % hostname).encode())
                answer = http.client.HTTPResponse(secure)
                answer.begin()
                return answer.status
    except (OSError, http.client.HTTPException):
        return None


def install_php_apps(app, connect, authenticate, database_helper=None):
    tools = app.state.php_app_tools = SimpleNamespace(call=site_commands_api.invoke, check=probe, sleep=time.sleep, wordpress=invoke_wp_helper,
                                                      database=database_helper or _default_database_helper())
    one_at_a_time = threading.Semaphore(1)                  # Composer needs most of a small server's memory

    def load(db, user, domain_id, write=True):
        row = db.execute(ROW_SQL, (str(domain_id),)).fetchone() if UUID_RE.match(str(domain_id)) else None
        if not row or not (user['role'] == 'superadmin'
                           or (user['role'] == 'customer' and row['owner_user_id'] == user['id'])
                           or (user['role'] == 'reseller' and user['id'] in (row['reseller_id'], row['owner_reseller']))):
            raise HTTPException(404, 'Alan adı bulunamadı')
        if write and (user['role'] == 'customer' or user.get('legacy')):
            raise HTTPException(403, 'Kurulumu yönetici veya bayi yapar')
        if row['kind'] == 'alias' or row['runtime'] != 'php' or row['site_domain'] != row['hostname']:
            raise HTTPException(422, 'Kurulum yalnız kendi sitesi olan PHP adreslerine yapılır')
        return row

    def stored(db, site_id):
        return db.execute('SELECT * FROM site_php_apps WHERE site_id=%s', (site_id,)).fetchone()

    def change(site_id, **values):
        with connect() as db:
            return db.execute('UPDATE site_php_apps SET %s,updated_at=now() WHERE site_id=%%s RETURNING site_id'
                              % ','.join(key + '=%s' for key in values), (*values.values(), site_id)).fetchone()

    def end(site_id, status, **values):
        """The result and the end of the job in one step: the site is free when the page learns it."""
        for left in range(20, -1, -1):
            try:
                with connect() as db:
                    db.execute("UPDATE jobs SET status=%s,updated_at=now() WHERE site_id=%s AND operation='install-app' AND status='running'",
                               ('succeeded' if status == 'done' else 'failed', site_id))
                    db.execute('UPDATE site_php_apps SET status=%%s,%s,updated_at=now() WHERE site_id=%%s'
                               % ','.join(key + '=%s' for key in values), (status, *values.values(), site_id))
                return
            except OperationalError:                        # the panel's database is away for a moment
                if not left:
                    raise
                tools.sleep(3)

    # -- the work ------------------------------------------------------------
    def wait_for_site(site_id):
        """True when it can start, False when the site is gone."""
        until = time.monotonic() + SITE_SECONDS
        while True:
            with connect() as db:
                row = db.execute('SELECT s.state FROM sites s JOIN site_php_apps a ON a.site_id=s.id WHERE s.id=%s',
                                 (site_id,)).fetchone()
            if not row:
                return False
            if row['state'] == 'ready':
                return True
            if row['state'] == 'failed' or time.monotonic() > until:
                raise Stopped('Site açılamadığı için kurulum yapılmadı')
            tools.sleep(2)

    def open_job(site_id):
        """The job row keeps every other operation away from the site."""
        for _ in range(200):
            job = str(uuid4())
            try:
                with connect() as db:
                    db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id) SELECT %s,'install-app','running',"
                               "actor_id,site_id FROM site_php_apps WHERE site_id=%s", (job, site_id))
                return job
            except UniqueViolation:
                tools.sleep(3)
        raise Stopped('Sitede başka bir işlem sürüyor; bitince yeniden deneyin')

    def open_already(site_id):
        with connect() as db:
            row = db.execute("SELECT id FROM jobs WHERE site_id=%s AND operation='install-app' AND status='running'", (site_id,)).fetchone()
        return row and row['id']

    def order(row, name, secret):
        account = {'name': name, 'user': name, 'password': secret}
        if row['app'] == 'laravel':
            return {'url': 'https://' + row['hostname'], 'name': row['hostname'], 'database': account}
        return dict(row['options'], db_name=name, db_user=name, db_password=secret, db_host='localhost',
                    admin_password=secrets.token_urlsafe(18), core=WORDPRESS_CORE)

    def begin(row):
        name = '%s-%s' % (row['app'], secrets.token_hex(4))
        secret = generate_password()
        change(row['site_id'], status='running', database=name)
        if not _db_ok(tools.database('create', row['site_id'], name, name, secret)):
            raise Stopped('Veritabanı açılamadı')
        out = tools.call('install', {'site': row['site_id'], 'app': row['app'], 'data': order(row, name, secret)})
        if out.get('status') != 'ok':
            raise Stopped(out.get('message') or 'Sunucu kurulumu başlatamadı')

    def follow(row):
        until, site_id = time.monotonic() + RUN_SECONDS, row['site_id']
        with connect() as db:
            since = stored(db, site_id)['updated_at'].timestamp()
        while time.monotonic() < until:
            out = tools.call('status', {'site': site_id})
            if out.get('status') != 'ok':                   # the installation itself goes on
                tools.sleep(5)
                continue
            run = out.get('run') or {}
            if run.get('tool') != row['app'] or run.get('started_at', 0) + 2 < since:
                raise Stopped('Kurulum yarım kaldı')
            if run.get('status') == 'ok':
                return run
            if run.get('status') != 'running':
                raise Stopped(run.get('message') or 'Kurulum yarım kaldı')
            tools.sleep(2)
        tools.call('stop', {'site': site_id})
        raise Stopped('Kurulum çok uzun sürdü')

    def finish(row, run):
        note = ''
        try:                                                # the files are in place: whatever fails here, they stay
            if row['app'] == 'wordpress':
                app.state.wordpress_installed(row['domain_id'], row['site_id'], run.get('version'), run.get('locale'), row['database'])
            else:
                app.state.serve_folder(row['domain_id'], '/public', {'id': row['actor_id'], 'role': 'superadmin'})
        except Exception as error:                          # noqa: BLE001
            log.exception('last step of the installation failed for %s', row['site_id'])
            note = ('Kurulum bitti ama WordPress sekmesine kaydedilemedi; o sekmede “Tara” düğmesine basın' if row['app'] == 'wordpress' else
                    'Kurulum bitti ama çalışma dizini /public yapılamadı: %s' % (
                        error.detail if isinstance(error, HTTPException) else 'Web Kuralları sayfasından seçin'))
        answer = None if note else tools.check(row['hostname'])
        if not note and (answer is None or answer >= 500):
            note = 'Kurulum bitti ama site %s; Günlükler sayfasına bakın' % (
                'cevap vermiyor' if answer is None else '%d hatası veriyor' % answer)
        end(row['site_id'], 'done', version=run.get('version') or '', message=note[:600])

    def work(site_id, resumed=False):
        job, installed = None, False
        try:
            if not resumed and not wait_for_site(site_id):
                return
            with one_at_a_time:
                job = resumed and open_already(site_id) or open_job(site_id)
                with connect() as db:
                    row = db.execute('SELECT a.*,d.id AS domain_id,d.hostname FROM site_php_apps a JOIN sites s ON s.id=a.site_id'
                                     " JOIN domains d ON d.site_id::text=s.id AND d.hostname=s.domain AND d.status<>'deleted'"
                                     ' WHERE a.site_id=%s', (site_id,)).fetchone()
                if not row:
                    return
                if not resumed:
                    begin(row)
                run = follow(row)
                installed = True
                finish(row, run)
        except Stopped as error:
            failed(site_id, str(error))
        except HTTPException as error:
            failed(site_id, str(error.detail))
        except Exception:                                   # noqa: BLE001 - a thread: nobody else would see it
            log.exception('php app installation failed for %s', site_id)
            if not installed:                               # else the site works: its database must stay
                failed(site_id, 'Kurulum beklenmeyen bir hatayla durdu')
        finally:
            if job:                                         # the site was removed meanwhile
                with connect() as db:
                    db.execute("UPDATE jobs SET status='failed',updated_at=now() WHERE id=%s AND status='running'", (job,))

    def failed(site_id, reason):
        """The site stays an empty PHP site: only the database of this installation goes."""
        with connect() as db:
            row = stored(db, site_id)
        if not row:
            return
        if row['database'] and row['status'] == 'running':
            try:
                tools.database('delete', site_id, row['database'])
            except Exception:                               # noqa: BLE001
                log.exception('database of a failed installation is left: %s', row['database'])
        end(site_id, 'failed', database='', message=reason[:600])

    def start(site_id, resumed=False):
        threading.Thread(target=work, args=(site_id, resumed), name='php-app', daemon=True).start()

    def recover():
        """After a restart of the panel: go on where the installations are."""
        with connect() as db:
            db.execute("UPDATE jobs SET status='failed',updated_at=now() WHERE operation='install-app' AND status='running'"
                       " AND NOT EXISTS (SELECT 1 FROM site_php_apps a WHERE a.site_id=jobs.site_id AND a.status='running')")
            rows = db.execute("SELECT site_id,status FROM site_php_apps WHERE status IN ('waiting','running')").fetchall()
        for row in rows:
            start(row['site_id'], row['status'] == 'running')

    app.state.php_app_start = start

    # -- the page of the site ------------------------------------------------
    @app.get('/domains/{domain_id}/php-app')
    def php_app(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, write=False)
            found = stored(db, row['site_id'])
            busy = db.execute('SELECT 1 FROM jobs WHERE site_id=%s AND ' + BUSY, (row['site_id'],)).fetchone()
        active = bool(found) and found['status'] in ('waiting', 'running')
        may = user['role'] != 'customer' and not user.get('legacy') and not active
        free = (may and not busy and row['state'] == 'ready' and row['subscription_status'] == 'active'
                and row['status'] == 'active' and not row['active_release'])
        live = {}
        if free or found and found['status'] in ('running', 'failed'):
            live = tools.call('status', {'site': row['site_id'], 'empty': free})
        # wait: the site is being made or something else runs on it; ask again.
        out = {'empty': bool(free and live.get('empty')), 'wait': bool(may and busy), 'install': None}
        if found:
            run = live.get('run') or {}
            out['install'] = {'app': found['app'], 'status': found['status'], 'version': found['version'],
                              'message': found['message'], 'options': found['options'],
                              'output': (run.get('output') or '')[-6000:] if found['status'] in ('running', 'failed') and run.get('tool') == found['app'] else '',
                              'login': found['app'] == 'wordpress' and found['status'] == 'done' and user['role'] != 'customer'}
        return out

    @app.post('/domains/{domain_id}/php-app', status_code=202)
    def install_app(domain_id: str, body: PhpAppIn, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
        if row['subscription_status'] != 'active' or row['status'] == 'suspended':
            raise HTTPException(409, 'Site askıda; önce askıdan alın')
        if row['state'] != 'ready':
            raise HTTPException(409, 'Site hâlâ kuruluyor')
        if row['active_release']:
            raise HTTPException(409, 'Bu sitede Dağıtım’dan yayınlanan bir sürüm var; kurulum yalnız boş siteye yapılır')
        if not tools.call('status', {'site': row['site_id'], 'empty': True}).get('empty'):
            raise HTTPException(409, 'Site klasöründe dosya var; kurulum yalnız boş klasöre yapılır')
        with connect() as db:
            db.execute('SELECT 1 FROM sites WHERE id=%s FOR UPDATE', (row['site_id'],))
            found = stored(db, row['site_id'])
            if found and found['status'] in ('waiting', 'running') or db.execute(
                    'SELECT 1 FROM jobs WHERE site_id=%s AND ' + BUSY, (row['site_id'],)).fetchone():
                raise HTTPException(409, 'Sitede başka bir işlem sürüyor; bitince yeniden deneyin')
            queue(db, row['site_id'], row['subscription_id'], body, user.get('id'))
            safe_record(db, request, 'php_app', user=user, meta={'domain': row['hostname'], 'app': body.app})
        start(row['site_id'])
        return {'status': 'started'}

    @app.post('/domains/{domain_id}/php-app/login')
    def show_login(domain_id: str, request: Request, user=Depends(authenticate)):
        """Sets a new password for the WordPress administrator of the installation and shows it."""
        with connect() as db:
            row = load(db, user, domain_id)
            found = stored(db, row['site_id'])
        if not found or found['app'] != 'wordpress' or found['status'] != 'done':
            raise HTTPException(409, 'Bu sitede panelin kurduğu bir WordPress yok')
        name, password = found['options'].get('admin_user'), secrets.token_urlsafe(18)
        try:
            tools.wordpress('password', {'site_id': row['site_id'], 'domain': row['hostname'], 'admin_user': name, 'admin_password': password})
        except WpError as error:
            raise HTTPException(409, '“%s” adlı kullanıcı WordPress’te yok' % name if error.code == 'not_found'
                                else 'WordPress parolası değiştirilemedi; site açılıyor mu, bakın') from None
        with connect() as db:
            safe_record(db, request, 'php_app_login', user=user, meta={'domain': row['hostname']})
        return {'url': 'https://%s/wp-admin/' % row['hostname'], 'user': name, 'password': password}

    @app.delete('/domains/{domain_id}/php-app')
    def close_notice(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
            db.execute("DELETE FROM site_php_apps WHERE site_id=%s AND status IN ('failed','done')", (row['site_id'],))
        return {'status': 'ok'}

    return recover
