"""Scheduled tasks API (Plesk "Zamanlanmış Görevler").

Validation lives here and again in the root runner (ops/cloudpanel-cron.py):
* PHP sites get kind=url only: a path on one of the site's own active domains,
  called through local nginx, so the hardened PHP pool applies.
* Container sites may also use kind=command, run inside the container as its
  non-root user. Nothing ever runs as a shell on the host.
After every change the cron file is rebuilt (`cloudpanel-cron sync`).
"""
import re
import subprocess
import threading
import uuid

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from auth_2fa import safe_record
from database import serialize
from limits_core import limit_value, row_limits

HELPER = '/usr/local/sbin/cloudpanel-cron'
MAX_JOBS_PER_SITE = 20
# Sites whose cron may run a command, with the site's own user (cloudpanel-node).
COMMAND_KINDS = ('node', 'python', 'dotnet')
UUID_RE = re.compile(r'\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
PATH_RE = re.compile(r'\A/[A-Za-z0-9/_.~\-?=&+:,%]{0,499}\Z')
# PHP CLI script relative to the domain's docroot; no '..', no leading '/'.
PHP_PATH_RE = re.compile(r'\A(?!.*(?:^|/)\.\.(?:/|$))[A-Za-z0-9_][A-Za-z0-9_./-]{0,299}\.php\Z')
FIELD_RE = re.compile(r'\A(?:\*|\d{1,2}(?:-\d{1,2})?)(?:/\d{1,2})?(?:,(?:\*|\d{1,2}(?:-\d{1,2})?)(?:/\d{1,2})?)*\Z')
RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
MACROS = ('@hourly', '@daily', '@weekly', '@monthly')


def valid_schedule(text):
    text = (text or '').strip()
    if text in MACROS:
        return True
    fields = text.split()
    if len(fields) != 5:
        return False
    for field, (low, high) in zip(fields, RANGES):
        if not FIELD_RE.match(field):
            return False
        for part in field.split(','):
            base, _, step = part.partition('/')
            if step and not 1 <= int(step) <= high:
                return False
            if base != '*':
                bounds = [int(n) for n in base.split('-')]
                if any(not low <= n <= high for n in bounds) or (len(bounds) == 2 and bounds[0] > bounds[1]):
                    return False
    return True


def default_helper(*args):
    try:
        out = subprocess.run(['/usr/bin/sudo', '-n', HELPER, *args], capture_output=True,
                             timeout=3700, check=False,
                             env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    except Exception:  # noqa: BLE001
        return False
    return out.returncode == 0


class CronIn(BaseModel):
    model_config = ConfigDict(extra='forbid')
    kind: str = Field(pattern='^(url|command|php)$')
    schedule: str = Field(min_length=5, max_length=100)
    host: str | None = Field(default=None, max_length=253)
    target: str = Field(min_length=1, max_length=1000)
    description: str | None = Field(default=None, max_length=200)
    enabled: bool = True


class CronPatch(BaseModel):
    model_config = ConfigDict(extra='forbid')
    schedule: str | None = Field(default=None, min_length=5, max_length=100)
    host: str | None = Field(default=None, max_length=253)
    target: str | None = Field(default=None, min_length=1, max_length=1000)
    description: str | None = Field(default=None, max_length=200)
    enabled: bool | None = None


def _iso(value):
    return value.isoformat() if value is not None and hasattr(value, 'isoformat') else value


def job_out(row):
    return {'id': str(row['id']), 'site_id': str(row['site_id']), 'kind': row['kind'],
            'schedule': row['schedule'], 'host': row['host'], 'target': row['target'],
            'description': row['description'], 'enabled': row['enabled'],
            'created_at': _iso(row['created_at']), 'last_run_at': _iso(row['last_run_at']),
            'last_status': row['last_status'], 'last_exit': row['last_exit'],
            'last_duration_ms': row['last_duration_ms'], 'last_output': row['last_output']}


def install_cron(app, connect, authenticate):
    app.state.cron_helper = getattr(app.state, 'cron_helper', None) or default_helper

    def helper(*args):
        return app.state.cron_helper(*args)

    def scope(user):
        if user.get('legacy') or user['role'] == 'superadmin':
            return 'TRUE', ()
        if user['role'] == 'reseller':
            return 'sub.reseller_id=%s', (user['id'],)
        return 'sub.owner_user_id=%s', (user['id'],)

    def load_site(db, user, site_id):
        where, params = scope(user)
        row = db.execute(
            "SELECT s.id,s.kind,s.state,s.subscription_id FROM sites s"
            " JOIN subscriptions sub ON sub.id=s.subscription_id"
            " WHERE s.id=%s AND sub.status<>'deleted' AND (" + where + ')',
            (str(site_id), *params)).fetchone()
        if not row:
            raise HTTPException(404, 'Site bulunamadı')
        return row

    def load_job(db, user, job_id):
        if not UUID_RE.match(str(job_id)):
            raise HTTPException(404, 'Görev bulunamadı')
        where, params = scope(user)
        row = db.execute(
            "SELECT j.*,s.kind AS site_kind FROM site_cron_jobs j JOIN sites s ON s.id=j.site_id"
            " JOIN subscriptions sub ON sub.id=s.subscription_id"
            " WHERE j.id=%s AND (" + where + ')', (str(job_id), *params)).fetchone()
        if not row:
            raise HTTPException(404, 'Görev bulunamadı')
        return row

    def check(db, site, kind, schedule, host, target):
        if not valid_schedule(schedule):
            raise HTTPException(422, 'Geçersiz zamanlama (5 alanlı cron ifadesi ya da @hourly/@daily/@weekly/@monthly)')
        if any(ch in target for ch in '\x00\r\n'):
            raise HTTPException(422, 'Komut tek satır olmalı')
        if kind == 'php':
            if site['kind'] != 'php':
                raise HTTPException(422, 'PHP betiği yalnız PHP sitelerinde çalışır')
            if not PHP_PATH_RE.match(target):
                raise HTTPException(422, "Betik yolu docroot'a göre olmalı (ör. wp-cron.php), '..' içeremez")
        if kind in ('url', 'php'):
            host = (host or '').strip().lower()
            ok = db.execute(
                "SELECT 1 FROM domains WHERE site_id=%s AND status='active' AND kind<>'alias'"
                ' AND lower(hostname::text)=%s', (str(site['id']), host)).fetchone()
            if not ok:
                raise HTTPException(422, 'Alan adı bu siteye ait olmalı')
            if kind == 'url' and not PATH_RE.match(target):
                raise HTTPException(422, "Yol '/' ile başlamalı ve yalnız URL karakterleri içermeli")
            return host
        if site['kind'] not in COMMAND_KINDS:
            raise HTTPException(422, 'PHP sitelerinde komut çalıştırılmaz; URL görevi kullanın')
        return None

    def sync():
        return bool(helper('sync'))

    @app.get('/subscriptions/{subscription_id}/cron')
    def list_cron(subscription_id: str, user=Depends(authenticate)):
        if not UUID_RE.match(str(subscription_id)):
            raise HTTPException(404, 'Abonelik bulunamadı')
        where, params = scope(user)
        with connect() as db:
            sub = db.execute("SELECT sub.id,sub.limits,sub.addon_limits FROM subscriptions sub WHERE sub.id=%s"
                             " AND sub.status<>'deleted' AND (" + where + ')',
                             (str(subscription_id), *params)).fetchone()
            if not sub:
                raise HTTPException(404, 'Abonelik bulunamadı')
            sites = db.execute(
                "SELECT s.id,s.kind,s.state,(SELECT coalesce(json_agg(d.hostname::text ORDER BY"
                " CASE d.kind WHEN 'primary' THEN 0 ELSE 1 END,d.hostname),'[]') FROM domains d"
                " WHERE d.site_id=s.id AND d.status='active' AND d.kind<>'alias') AS hosts"
                " FROM sites s WHERE s.subscription_id=%s ORDER BY s.created_at",
                (str(subscription_id),)).fetchall()
            jobs = db.execute(
                'SELECT j.* FROM site_cron_jobs j JOIN sites s ON s.id=j.site_id'
                ' WHERE s.subscription_id=%s ORDER BY j.created_at', (str(subscription_id),)).fetchall()
        return {'sites': [{'site_id': str(s['id']), 'kind': s['kind'], 'state': s['state'],
                           'hosts': list(s['hosts'] or []),
                           'commands': s['kind'] in COMMAND_KINDS,
                           'php_cli': s['kind'] == 'php'} for s in sites],
                'jobs': [job_out(j) for j in jobs], 'limit': MAX_JOBS_PER_SITE,
                # Subscription-wide max_cron (effective, null = unlimited).
                'plan_limit': {'used': len(jobs),
                               'limit': limit_value(row_limits(sub), 'max_cron')}}

    @app.post('/sites/{site_id}/cron', status_code=201)
    def create_cron(site_id: str, body: CronIn, request: Request, user=Depends(authenticate)):
        if user.get('legacy'):
            raise HTTPException(403, 'Yetki yok')
        with connect() as db:
            serialize(db)  # two requests must not both see the last free slot
            site = load_site(db, user, site_id)
            if db.execute('SELECT count(*) AS n FROM site_cron_jobs WHERE site_id=%s',
                          (str(site['id']),)).fetchone()['n'] >= MAX_JOBS_PER_SITE:
                raise HTTPException(409, 'Site başına en çok %d görev' % MAX_JOBS_PER_SITE)
            # Plan/add-on max_cron over the whole subscription (migration 067).
            from subscription_api import enforce_count_limit
            enforce_count_limit(db, site['subscription_id'], 'cron')
            host = check(db, site, body.kind, body.schedule, body.host, body.target)
            job_id = str(uuid.uuid4())
            db.execute('INSERT INTO site_cron_jobs(id,site_id,kind,schedule,host,target,description,'
                       'enabled,created_by) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                       (job_id, str(site['id']), body.kind, body.schedule.strip(), host,
                        body.target.strip(), (body.description or '').strip() or None,
                        body.enabled, user.get('id')))
            safe_record(db, request, 'cron_create', user=user,
                        meta={'job_id': job_id, 'site_id': str(site['id']), 'kind': body.kind})
            row = db.execute('SELECT * FROM site_cron_jobs WHERE id=%s', (job_id,)).fetchone()
        out = job_out(row)
        out['applied'] = sync()
        return out

    @app.patch('/cron/{job_id}')
    def update_cron(job_id: str, body: CronPatch, request: Request, user=Depends(authenticate)):
        if user.get('legacy'):
            raise HTTPException(403, 'Yetki yok')
        sent = body.model_dump(exclude_unset=True)
        with connect() as db:
            row = load_job(db, user, job_id)
            site = {'id': row['site_id'], 'kind': row['site_kind']}
            schedule = sent.get('schedule', row['schedule'])
            target = sent.get('target', row['target'])
            host = check(db, site, row['kind'], schedule, sent.get('host', row['host']), target)
            db.execute('UPDATE site_cron_jobs SET schedule=%s,host=%s,target=%s,description=%s,'
                       'enabled=%s WHERE id=%s',
                       (schedule.strip(), host, target.strip(),
                        (sent.get('description', row['description']) or '').strip() or None,
                        sent.get('enabled', row['enabled']), str(row['id'])))
            safe_record(db, request, 'cron_update', user=user,
                        meta={'job_id': str(row['id']), 'fields': sorted(sent)})
            fresh = db.execute('SELECT * FROM site_cron_jobs WHERE id=%s', (str(row['id']),)).fetchone()
        out = job_out(fresh)
        out['applied'] = sync()
        return out

    @app.delete('/cron/{job_id}')
    def delete_cron(job_id: str, request: Request, user=Depends(authenticate)):
        if user.get('legacy'):
            raise HTTPException(403, 'Yetki yok')
        with connect() as db:
            row = load_job(db, user, job_id)
            db.execute('DELETE FROM site_cron_jobs WHERE id=%s', (str(row['id']),))
            safe_record(db, request, 'cron_delete', user=user, meta={'job_id': str(row['id'])})
        return {'status': 'deleted', 'applied': sync()}

    @app.post('/cron/{job_id}/run', status_code=202)
    def run_cron(job_id: str, request: Request, user=Depends(authenticate)):
        if user.get('legacy'):
            raise HTTPException(403, 'Yetki yok')
        with connect() as db:
            row = load_job(db, user, job_id)
            db.execute("UPDATE site_cron_jobs SET last_status='running' WHERE id=%s", (str(row['id']),))
            safe_record(db, request, 'cron_run', user=user, meta={'job_id': str(row['id'])})
        threading.Thread(target=helper, args=('run', str(row['id'])), daemon=True).start()
        return {'status': 'started'}
