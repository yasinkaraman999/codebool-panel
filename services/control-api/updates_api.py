"""Superadmin "Güvenlik ve Güncellemeler" API (status, list refresh, update jobs, reboot).

All routes are superadmin only and protected by the browser CSRF middleware:

* ``GET /system/updates`` returns the root helper's read-only status (OS,
  kernel, reboot marker, apt list age, simulated upgrades, component versions,
  Docker images, security posture checks). The result is cached in memory for
  ten minutes; ``?fresh=1`` bypasses the cache but is itself throttled so a
  page that is hammered cannot run ``apt-get -s`` in a loop.
* ``POST /system/updates/refresh`` runs ``apt-get update`` (package lists only)
  through the helper, then re-collects the status. It is rate limited (one run
  per two minutes, server wide), written to the audit log and protected by the
  browser CSRF middleware like every other POST.

* ``POST /system/updates/apply`` ``{action, confirm}`` starts an update job
  (``os`` | ``security`` | ``cloudpanel``). ``confirm`` must equal the server
  host name (also returned by ``GET /system/updates`` as ``hostname``). One job
  at a time (409), one start per minute (429). The work is done by a detached
  root runner unit, never by this process: a PostgreSQL upgrade stops the API.
* ``GET /system/updates/jobs``, ``/jobs/latest``, ``/jobs/{id}`` return the
  runner's state file and the sanitised log tail (the page polls these).
* ``POST /system/updates/reboot`` ``{confirm, cancel?}`` schedules ``shutdown
  -r +1`` or cancels it; refused (409) while an update job runs.
* ``POST /system/panel/update`` installs the newest signed release of this panel
  (same job machinery, steps in ops/panel_update.py); ``POST /system/panel/check``
  looks for one now.

The API never installs, upgrades or removes a package itself, and never passes
a package name or path to root: the helper receives one of four fixed action
names, a strictly validated job id or a boolean.

Integration: ``install_updates(app, connect, authenticate, superadmin)``.
"""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import threading
import time

from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

HELPER = os.environ.get('CLOUDPANEL_UPDATES_HELPER',
                        '/usr/local/sbin/cloudpanel-updates-helper')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
CACHE_TTL = 600
FRESH_MIN_INTERVAL = 15
REFRESH_MIN_INTERVAL = 120
STATUS_TIMEOUT = 150
REFRESH_TIMEOUT = 330
APPLY_MIN_INTERVAL = 60
JOB_TIMEOUT = 30
APPLY_TIMEOUT = 45
PANEL_CHECK_TIMEOUT = 150
MAX_OUTPUT = 4 << 20
ACTIONS = ('os', 'security', 'cloudpanel')
JOB_ID_RE = re.compile(r'^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}\Z')
PANEL_CHECK_INTERVAL = 10
HELPER_VERBS = ('status', 'refresh', 'apply', 'job', 'jobs', 'reboot', 'panel-check')


class ApplyBody(BaseModel):
    action: str = Field(max_length=32)
    confirm: str = Field(default='', max_length=255)


class RebootBody(BaseModel):
    confirm: str = Field(default='', max_length=255)
    cancel: bool = False


def invoke_helper(verb, timeout, payload=None):
    """Call the root helper with a fixed verb; return its JSON object."""
    if verb not in HELPER_VERBS:
        raise RuntimeError('unsupported verb')
    try:
        result = subprocess.run(['/usr/bin/sudo', '-n', HELPER, verb],
                                input=json.dumps(payload or {}).encode(),
                                capture_output=True, timeout=timeout, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('updates helper unavailable') from None
    if len(result.stdout or b'') > MAX_OUTPUT:
        raise RuntimeError('updates helper output too large')
    try:
        data = json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        raise RuntimeError('updates helper returned invalid JSON') from None
    if not isinstance(data, dict):
        raise RuntimeError('updates helper returned invalid JSON')
    return data


def install_updates(app, connect, authenticate, superadmin, helper=None, audit=None,
                    clock=time.time, hostname=None):
    call = helper or invoke_helper
    cache = {'data': None, 'at': 0.0}
    state = {'last_refresh': 0.0, 'last_fresh': 0.0, 'last_apply': 0.0, 'last_check': 0.0}
    status_lock = threading.Lock()
    refresh_lock = threading.Lock()
    apply_lock = threading.Lock()
    audited = []  # finished job ids already written to the audit log (bounded)

    def server_hostname():
        return (hostname() if callable(hostname) else hostname) or socket.gethostname()

    def record(request, user, event, meta):
        if audit is not None:
            audit(request, user, event, meta)
            return
        try:  # audit must not break the operation it describes
            from auth_2fa import safe_record
            with connect() as db:
                safe_record(db, request, event, user=user, meta=meta)
        except Exception:  # noqa: BLE001
            pass

    def result_recorded(job_id):
        """The helper keeps its last job; a restart must not log it again."""
        try:
            with connect() as db:
                return db.execute(
                    "SELECT 1 FROM auth_events WHERE type='system_updates_apply_result'"
                    " AND meta->>'job_id'=%s LIMIT 1", (str(job_id),)).fetchone() is not None
        except Exception:  # noqa: BLE001
            return False

    def run_helper(verb, timeout, payload=None):
        try:
            data = call(verb, timeout) if payload is None else call(verb, timeout, payload)
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 - helper faults stay opaque
            raise HTTPException(503, 'Güncelleme durumu okunamadı; sunucuyu kontrol edin') from None
        if not isinstance(data, dict):
            raise HTTPException(503, 'Güncelleme durumu geçersiz yanıt verdi')
        return data

    def collect():
        data = run_helper('status', STATUS_TIMEOUT)
        cache['data'] = data
        cache['at'] = clock()
        return data

    def payload(data, hit):
        age = max(0, int(clock() - cache['at'])) if cache['at'] else 0
        return {**data, 'cached': hit, 'cache_age_seconds': age,
                'cache_ttl_seconds': CACHE_TTL, 'can_apply': True,
                'hostname': server_hostname()}

    def cached():
        """The same status for other pages (security overview)."""
        # A status run takes several seconds, so an old answer is served while a
        # new one is collected; only an empty cache makes the caller wait.
        data = cache['data']
        if data is not None:
            if clock() - cache['at'] >= CACHE_TTL and status_lock.acquire(blocking=False):
                threading.Thread(target=renew, name='updates-status', daemon=True).start()
            return data
        with status_lock:
            return cache['data'] if cache['data'] is not None else collect()

    def renew():
        try:
            collect()
        except HTTPException:
            pass  # the old answer stays; the next caller tries again
        finally:
            status_lock.release()

    app.state.system_updates = cached

    def warm():
        """Collect once after a start, so the first page does not wait."""
        def first():
            try:
                cached()
            except HTTPException:
                pass
        threading.Thread(target=first, name='updates-warm', daemon=True).start()

    app.state.warm_updates = warm

    @app.get('/system/updates')
    def get_updates(fresh: int = Query(default=0, ge=0, le=1), user=Depends(authenticate)):
        superadmin(user)
        with status_lock:
            now = clock()
            valid = cache['data'] is not None and now - cache['at'] < CACHE_TTL
            if fresh and (now - state['last_fresh'] >= FRESH_MIN_INTERVAL or not valid):
                state['last_fresh'] = now
                return payload(collect(), False)
            if valid:
                return payload(cache['data'], True)
            return payload(collect(), False)

    @app.post('/system/updates/refresh')
    def refresh_updates(request: Request, user=Depends(authenticate)):
        superadmin(user)
        if not refresh_lock.acquire(blocking=False):
            raise HTTPException(429, 'Paket listesi zaten yenileniyor')
        try:
            now = clock()
            wait = int(REFRESH_MIN_INTERVAL - (now - state['last_refresh']))
            if state['last_refresh'] and wait > 0:
                raise HTTPException(429, 'Paket listesi az önce yenilendi; ' + str(wait) +
                                    ' saniye sonra tekrar deneyin',
                                    headers={'Retry-After': str(wait)})
            state['last_refresh'] = now
            record(request, user, 'system_updates_refresh_start', {})
            result = run_helper('refresh', REFRESH_TIMEOUT)
            record(request, user, 'system_updates_refresh', {
                'ok': bool(result.get('ok')), 'duration': result.get('duration'),
                'returncode': result.get('returncode')})
            with status_lock:
                status = collect()
            out = payload(status, False)
            out['refresh'] = {'ok': bool(result.get('ok')),
                              'duration': result.get('duration'),
                              'stderr_tail': str(result.get('stderr_tail') or '')[:2048],
                              'busy': bool(result.get('busy'))}
            return out
        finally:
            refresh_lock.release()

    # ------------------------------------------------------- update jobs

    def invalidate():
        # no status_lock: a slow status collection must not stall job polling
        cache['data'] = None
        cache['at'] = 0.0

    def check_confirm(value):
        if (value or '').strip() != server_hostname():
            raise HTTPException(400, 'Onay metni sunucu adıyla birebir eşleşmeli')

    def busy(result):
        job_id = result.get('job_id')
        suffix = ' (iş ' + job_id + ')' if isinstance(job_id, str) and JOB_ID_RE.match(job_id) else ''
        return HTTPException(409, 'Bir güncelleme zaten çalışıyor' + suffix)

    @app.post('/system/updates/apply')
    def apply_update(body: ApplyBody, request: Request, user=Depends(authenticate)):
        superadmin(user)
        if body.action not in ACTIONS:
            raise HTTPException(400, 'Geçersiz güncelleme türü')
        check_confirm(body.confirm)
        return start_job(body.action, request, user)

    def start_job(action, request, user):
        with apply_lock:
            now = clock()
            wait = int(APPLY_MIN_INTERVAL - (now - state['last_apply']))
            if state['last_apply'] and wait > 0:
                raise HTTPException(429, 'Güncelleme az önce başlatıldı; ' + str(wait) +
                                    ' saniye sonra tekrar deneyin',
                                    headers={'Retry-After': str(wait)})
            result = run_helper('apply', APPLY_TIMEOUT, {'action': action})
            if result.get('error') == 'busy':
                record(request, user, 'system_updates_apply',
                       {'action': action, 'result': 'busy', 'job_id': result.get('job_id')})
                raise busy(result)
            if not result.get('ok') or not JOB_ID_RE.match(str(result.get('job_id') or '')):
                record(request, user, 'system_updates_apply',
                       {'action': action, 'result': 'error', 'error': str(result.get('error'))[:60]})
                raise HTTPException(503, 'Güncelleme başlatılamadı; sunucuyu kontrol edin')
            state['last_apply'] = now
            record(request, user, 'system_updates_apply',
                   {'action': action, 'result': 'started', 'job_id': result['job_id']})
        return {'ok': True, 'job_id': result['job_id'], 'action': action}

    @app.post('/system/panel/update')
    def update_panel(request: Request, user=Depends(authenticate)):
        superadmin(user)
        return start_job('panel', request, user)

    @app.post('/system/panel/check')
    def check_panel(user=Depends(authenticate)):
        superadmin(user)
        now = clock()
        if state['last_check'] and now - state['last_check'] < PANEL_CHECK_INTERVAL:
            raise HTTPException(429, 'Az önce denetlendi; birkaç saniye sonra tekrar deneyin')
        state['last_check'] = now
        result = run_helper('panel-check', PANEL_CHECK_TIMEOUT)
        if not result.get('ok'):
            raise HTTPException(503, 'Yeni sürüm denetlenemedi: ' + str(result.get('detail') or '')[:200])
        return {'ok': True, 'version': result.get('version'), 'new': bool(result.get('new'))}

    def job_payload(result, user_request=None, user=None):
        job = result.get('job')
        if isinstance(job, dict) and job.get('state') in ('ok', 'failed') and job.get('id') not in audited:
            audited.append(job.get('id'))
            del audited[:-50]
            invalidate()
            if user_request is not None and not result_recorded(job.get('id')):
                record(user_request, user, 'system_updates_apply_result',
                       {'job_id': job.get('id'), 'action': job.get('action'), 'result': job.get('state'),
                        'exit_code': job.get('exit_code')})
        return {'job': job, 'log': str(result.get('log') or ''), 'running': bool(result.get('running')),
                'reboot_scheduled': result.get('reboot_scheduled')}

    @app.get('/system/updates/jobs')
    def list_jobs(user=Depends(authenticate)):
        superadmin(user)
        result = run_helper('jobs', JOB_TIMEOUT)
        jobs = result.get('jobs')
        return {'jobs': jobs if isinstance(jobs, list) else []}

    @app.get('/system/updates/jobs/latest')
    def latest_job(request: Request, user=Depends(authenticate)):
        superadmin(user)
        result = run_helper('job', JOB_TIMEOUT, {})
        if not result.get('ok'):
            raise HTTPException(503, 'İş durumu okunamadı')
        return job_payload(result, request, user)

    @app.get('/system/updates/jobs/{job_id}')
    def get_job(job_id: str, request: Request, user=Depends(authenticate)):
        superadmin(user)
        if not JOB_ID_RE.match(job_id):
            raise HTTPException(400, 'Geçersiz iş numarası')
        result = run_helper('job', JOB_TIMEOUT, {'id': job_id})
        if result.get('error') == 'not_found':
            raise HTTPException(404, 'İş bulunamadı')
        if not result.get('ok'):
            raise HTTPException(503, 'İş durumu okunamadı')
        return job_payload(result, request, user)

    @app.post('/system/updates/reboot')
    def reboot_server(body: RebootBody, request: Request, user=Depends(authenticate)):
        superadmin(user)
        if not body.cancel:
            check_confirm(body.confirm)
        result = run_helper('reboot', JOB_TIMEOUT, {'cancel': body.cancel})
        if result.get('error') == 'busy':
            record(request, user, 'system_updates_reboot',
                   {'result': 'busy', 'job_id': result.get('job_id')})
            raise busy(result)
        ok = bool(result.get('ok'))
        record(request, user, 'system_updates_reboot_cancel' if body.cancel else 'system_updates_reboot',
               {'result': 'ok' if ok else 'error'})
        if not ok:
            raise HTTPException(503, 'Yeniden başlatma işlemi yapılamadı')
        invalidate()
        if body.cancel:
            return {'ok': True, 'cancelled': True}
        return {'ok': True, 'seconds': int(result.get('seconds') or 60),
                'scheduled_at': result.get('scheduled_at')}
