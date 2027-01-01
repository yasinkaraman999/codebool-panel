"""Mail operations: single-mailbox restore, queue, delivery log, RBL status.

Routes (docs/mail-server.md §18)
  GET  /domains/{id}/mail/log                          delivery log of one domain
  GET  /domains/{id}/mail/mailboxes/{mid}/backups      runs holding the domain's mail
  POST /domains/{id}/mail/mailboxes/{mid}/restore      merge one mailbox (job)
  GET  /domains/{id}/mail/restores                     recent mailbox restores
  GET  /admin/mail/log                                 every domain (superadmin)
  GET  /admin/mail/queue                               postqueue -j (superadmin)
  POST /admin/mail/queue                               flush/retry/delete/hold/release
  GET  /admin/mail/rbl  POST /admin/mail/rbl/check     blocklist status / run now

Scope: superadmin sees everything; a reseller the domains of its customers'
subscriptions; a customer its own subscriptions' domains. The delivery log is
filtered by the root helper (domains list) *and* again here, so a helper bug
cannot leak another tenant's addresses. A mailbox restore is a merge: the
helper only adds messages the mailbox lacks (never deletes or overwrites).
"""
from __future__ import annotations

import json
import logging
import re
from uuid import UUID, uuid4

from fastapi import Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

import mail_rbl

log = logging.getLogger('cloudpanel.mail_ops')

RESTORE_OPERATION = 'restore-mailbox'
RUN_RESTORE_OPERATION = 'restore-run'
COMPLETED = ('succeeded', 'verified')
LOG_STATUSES = ('sent', 'bounced', 'deferred', 'rejected')
QUEUE_ACTIONS = ('flush', 'retry', 'delete', 'hold', 'release')
QUEUE_ID_RE = re.compile(r'^[0-9A-Za-z]{5,20}$')
QUERY_RE = re.compile(r'^[a-z0-9@._+=-]{1,254}$')
UUID_RE = re.compile(r'^[0-9a-fA-F-]{36}$')
HOST_RE = re.compile(r'^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$')
RESTORE_ERRORS = {
    'not_found': 'Bu yedekte posta kutusu bulunamadı.',
    'invalid_input': 'Geri yükleme isteği reddedildi.',
    'busy': 'Başka bir geri yükleme sürüyor; biraz sonra yeniden deneyin.',
    'verify_failed': 'Yedek doğrulanamadı.',
    'insufficient_space': 'Geri yükleme için yeterli disk alanı yok.',
    'remote_unavailable': 'Uzak yedek deposuna ulaşılamadı.',
    'config_invalid': 'Yedek yapılandırması kullanılamıyor.',
    'restore_failed': 'Geri yükleme tamamlanamadı; posta kutusu değiştirilmedi.',
}


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class MailboxRestoreIn(StrictModel):
    run_id: str = Field(min_length=36, max_length=36)
    confirm: str = Field(min_length=1, max_length=320)


class QueueActionIn(StrictModel):
    action: str = Field(min_length=4, max_length=10)
    queue_id: str | None = Field(default=None, max_length=20)


def filter_log_entries(entries, domains):
    """Keep rows whose sender or recipient domain is in ``domains`` (None = all)."""
    out = []
    wanted = None if domains is None else {str(item).lower() for item in domains}
    for row in entries or []:
        if not isinstance(row, dict):
            continue
        if wanted is not None:
            sender = str(row.get('from') or '').lower().rpartition('@')[2]
            rcpt = str(row.get('to') or '').lower().rpartition('@')[2]
            if sender not in wanted and rcpt not in wanted:
                continue
        out.append({key: row.get(key) for key in
                    ('time', 'queue_id', 'from', 'to', 'status', 'relay', 'dsn', 'reason',
                     'service')})
    return out


def log_params(hours, status, q, limit):
    if status is not None and status not in LOG_STATUSES:
        raise HTTPException(422, 'Geçersiz durum filtresi')
    query = (q or '').strip().lower() or None
    if query is not None and not QUERY_RE.match(query):
        raise HTTPException(422, 'Geçersiz adres araması')
    return {'hours': int(hours), 'status': status, 'query': query, 'limit': int(limit)}


def domain_pattern(hostname):
    """LIKE pattern for a jobs.result JSON text that names this domain (the
    API and the helper both write json.dumps defaults: '"domain": "x"')."""
    return '%' + json.dumps({'domain': str(hostname)})[1:-1] + '%'


def safe_job_result(value):
    """Customer-safe view of a restore job result (no host paths/details)."""
    if not isinstance(value, dict):
        return {}
    merge = value.get('merge') if isinstance(value.get('merge'), dict) else {}
    result = {'status': value.get('status'), 'phase': value.get('phase'),
              'mailbox': value.get('mailbox'), 'snapshot': value.get('snapshot'),
              'merge': {key: merge.get(key) for key in
                        ('added', 'present', 'folders', 'folders_created', 'bytes')
                        if key in merge}}
    code = value.get('error')
    if code:
        result['error'] = code if code in RESTORE_ERRORS else 'restore_failed'
        result['message'] = RESTORE_ERRORS[result['error']]
    if value.get('warnings'):
        result['warnings'] = len(value.get('warnings') or [])
    return result


def install_mail_ops(app, connect, authenticate, superadmin, helper=None, executor=None,
                     restore_runner=None, rbl_checker=None, audit=None):
    """Mount the mail operations routes; collaborators are injectable for tests."""
    timed = helper is None
    if helper is None:
        from mail_hosting_api import invoke_helper as helper  # noqa: N813
    if restore_runner is None:
        from backup_api import invoke_backup_verb

        def restore_runner(payload):
            return invoke_backup_verb(RESTORE_OPERATION, payload)
    if audit is None:
        from backup_api import write_audit

        def audit(event, user, **fields):
            try:
                write_audit(event, user, **fields)
            except Exception:  # noqa: BLE001 - audit is best effort
                log.warning('mail_ops.audit.failed event=%s', event)

    def call(action, payload, timeout=60):
        try:
            data = helper(action, payload, timeout) if timed else helper(action, payload)
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 - helper faults stay opaque
            raise HTTPException(503, 'Posta yardımcısı başarısız; sunucuyu yönetici kontrol etmeli') from None
        if not isinstance(data, dict) or data.get('status') == 'error':
            raise HTTPException(503, 'Posta yardımcısı işlemi reddetti')
        return data

    def scope(user):
        if user.get('role') == 'superadmin':
            return 'TRUE', ()
        if user.get('role') == 'reseller':
            return 'sub.reseller_id=%s', (user['id'],)
        return 'sub.owner_user_id=%s', (user['id'],)

    def load_domain(db, user, domain_id):
        if not UUID_RE.match(str(domain_id)):
            raise HTTPException(404, 'Alan adı bulunamadı')
        where, params = scope(user)
        row = db.execute(
            'SELECT d.id,d.hostname,d.site_id,d.status,sub.status AS subscription_status,'
            ' sub.owner_user_id,sub.reseller_id FROM domains d'
            ' JOIN subscriptions sub ON sub.id=d.subscription_id'
            " WHERE d.id=%s AND d.status<>'deleted' AND sub.status<>'deleted'"
            ' AND (' + where + ')', (str(domain_id), *params)).fetchone()
        if not row:
            raise HTTPException(404, 'Alan adı bulunamadı')
        return row

    def load_mailbox(db, row, mailbox_id):
        box = db.execute(
            'SELECT m.id,m.local_part FROM mailboxes m JOIN mail_domains md ON md.id=m.domain_id'
            ' WHERE m.id=%s AND md.domain=%s', (int(mailbox_id), str(row['hostname']))).fetchone()
        if not box:
            raise HTTPException(404, 'Posta kutusu bulunamadı')
        return box

    def self_service(user, row):
        if user.get('legacy'):
            raise HTTPException(403, 'Kullanıcı oturumu gerekli')
        if user.get('role') not in ('superadmin', 'reseller', 'customer'):
            raise HTTPException(403, 'Yetki yok')
        if user.get('role') == 'customer' and (row['subscription_status'] != 'active'
                                               or row['status'] == 'suspended'):
            raise HTTPException(403, 'Abonelik askıda olduğu için geri yükleme kapalı.')

    def mail_runs(db, hostname, limit=50):
        return db.execute(
            'SELECT r.id,r.snapshot,r.status,r.started_at,r.finished_at,r.backup_type,'
            ' r.storage,r.trigger,a.bytes FROM backup_runs r'
            ' JOIN backup_artifacts a ON a.run_id=r.id'
            " WHERE a.source=%s AND a.name LIKE 'mail-%%'"
            " AND r.status = ANY(%s) AND r.pruned_at IS NULL AND r.snapshot IS NOT NULL"
            ' ORDER BY r.started_at DESC NULLS LAST LIMIT %s',
            ('var/vmail/' + str(hostname), list(COMPLETED), limit)).fetchall()

    # ------------------------------------------------------------ delivery log
    def run_log(params, domains):
        payload = dict(params)
        if domains is not None:
            payload['domains'] = list(domains)
        data = call('log-query', payload, timeout=90)
        entries = filter_log_entries(data.get('entries'), domains)
        return {'entries': entries, 'source': data.get('source'), 'hours': params['hours'],
                'truncated': bool(data.get('truncated')), 'matched': data.get('matched'),
                'error': data.get('error')}

    @app.get('/domains/{domain_id}/mail/log')
    def domain_mail_log(domain_id: str, hours: int = Query(24, ge=1, le=168),
                        status: str | None = Query(None, max_length=10),
                        q: str | None = Query(None, max_length=254),
                        limit: int = Query(200, ge=1, le=1000),
                        user=Depends(authenticate)):
        params = log_params(hours, status, q, limit)
        with connect() as db:
            row = load_domain(db, user, domain_id)
        hostname = str(row['hostname']).lower()
        if not HOST_RE.match(hostname):
            raise HTTPException(422, 'Geçersiz alan adı')
        return dict(run_log(params, [hostname]), domain=hostname)

    @app.get('/admin/mail/log')
    def admin_mail_log(hours: int = Query(24, ge=1, le=168),
                       status: str | None = Query(None, max_length=10),
                       q: str | None = Query(None, max_length=254),
                       domain: str | None = Query(None, max_length=253),
                       limit: int = Query(200, ge=1, le=1000),
                       user=Depends(authenticate)):
        superadmin(user)
        params = log_params(hours, status, q, limit)
        domains = None
        if domain:
            value = domain.strip().lower()
            if not HOST_RE.match(value):
                raise HTTPException(422, 'Geçersiz alan adı')
            domains = [value]
        return run_log(params, domains)

    # ------------------------------------------------------------------ queue
    @app.get('/admin/mail/queue')
    def admin_mail_queue(user=Depends(authenticate)):
        superadmin(user)
        data = call('queue-list', {})
        return {'total': int(data.get('total') or 0), 'counts': data.get('counts') or {},
                'items': data.get('items') or [], 'truncated': bool(data.get('truncated'))}

    @app.post('/admin/mail/queue')
    def admin_mail_queue_action(body: QueueActionIn, user=Depends(authenticate)):
        superadmin(user)
        if user.get('legacy'):
            raise HTTPException(403, 'Kullanıcı oturumu gerekli')
        if body.action not in QUEUE_ACTIONS:
            raise HTTPException(422, 'Geçersiz kuyruk işlemi')
        payload = {'action': body.action}
        if body.action != 'flush':
            if not body.queue_id or not QUEUE_ID_RE.match(body.queue_id) \
                    or body.queue_id.upper() == 'ALL':
                raise HTTPException(422, 'Geçersiz kuyruk kimliği')
            payload['queue_id'] = body.queue_id
        data = call('queue-action', payload, timeout=120)
        audit('mail.queue.action', user, action=body.action, queue_id=payload.get('queue_id'))
        return {'action': body.action, 'queue_id': payload.get('queue_id'),
                'affected': data.get('affected')}

    # -------------------------------------------------------------------- RBL
    @app.get('/admin/mail/rbl')
    def admin_mail_rbl(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            last = mail_rbl.latest(db)
        return {'last': last, 'zones': [dict(zone) for zone in mail_rbl.ZONES]}

    @app.post('/admin/mail/rbl/check')
    def admin_mail_rbl_check(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            result = mail_rbl.run_check(db, 'manual', checker=rbl_checker)
        audit('mail.rbl.check', user, status=result.get('status'), listed=result.get('listed'))
        with connect() as db:
            return {'last': mail_rbl.latest(db), 'zones': [dict(zone) for zone in mail_rbl.ZONES]}

    # ------------------------------------------------------- mailbox restore
    @app.get('/domains/{domain_id}/mail/mailboxes/{mailbox_id}/backups')
    def mailbox_backups(domain_id: str, mailbox_id: int, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            box = load_mailbox(db, row, mailbox_id)
            runs = mail_runs(db, row['hostname'])
        allowed = True
        try:
            self_service(user, row)
        except HTTPException:
            allowed = False
        hostname = str(row['hostname'])
        return {'mailbox': {'id': box['id'], 'local_part': box['local_part'],
                            'email': box['local_part'] + '@' + hostname},
                'can_restore': allowed,
                'runs': [{'id': str(run['id']), 'snapshot': run['snapshot'],
                          'started_at': run['started_at'], 'finished_at': run['finished_at'],
                          'backup_type': run.get('backup_type') or 'full',
                          'storage': run.get('storage') or 'local',
                          'trigger': run.get('trigger') or 'schedule',
                          'bytes': int(run['bytes'] or 0) if user.get('role') == 'superadmin' else None}
                         for run in runs]}

    def submit(job_id, payload):
        def work():
            try:
                result = restore_runner(payload)
            except Exception:  # noqa: BLE001
                result = {'status': 'failed', 'error': 'restore_failed'}
            if not isinstance(result, dict):
                result = {'status': 'failed', 'error': 'restore_failed'}
            status = 'succeeded' if result.get('status') == 'restored' else 'failed'
            try:
                with connect() as db:
                    db.execute('UPDATE jobs SET status=%s,result=%s,updated_at=now() WHERE id=%s',
                               (status, json.dumps(dict(safe_job_result(result),
                                                        domain=payload['domain'])), job_id))
            except Exception:  # noqa: BLE001
                log.warning('mail_ops.restore.job_update_failed job=%s', job_id)
        if executor is None:
            work()
        else:
            executor.submit(work)

    @app.post('/domains/{domain_id}/mail/mailboxes/{mailbox_id}/restore', status_code=202)
    def mailbox_restore(domain_id: str, mailbox_id: int, body: MailboxRestoreIn,
                        user=Depends(authenticate)):
        try:
            run_id = str(UUID(body.run_id))
        except ValueError:
            raise HTTPException(404, 'Yedek bulunamadı') from None
        job_id = str(uuid4())
        with connect() as db:
            row = load_domain(db, user, domain_id)
            self_service(user, row)
            box = load_mailbox(db, row, mailbox_id)
            hostname = str(row['hostname'])
            email = box['local_part'] + '@' + hostname
            if body.confirm.strip().lower() not in (box['local_part'], email):
                raise HTTPException(422, 'Onay, posta kutusu adıyla aynı olmalı.')
            run = next((item for item in mail_runs(db, hostname, 500)
                        if str(item['id']) == run_id), None)
            if run is None:
                raise HTTPException(404, 'Bu yedekte alan adının postası yok')
            db.execute('SELECT pg_advisory_xact_lock(74182001)')
            busy = db.execute(
                "SELECT id FROM jobs WHERE status IN ('queued','running') AND ("
                ' operation=%s OR (operation=%s AND result LIKE %s))'
                ' LIMIT 1', (RUN_RESTORE_OPERATION, RESTORE_OPERATION,
                             domain_pattern(hostname))).fetchone()
            if busy:
                raise HTTPException(409, 'Başka bir geri yükleme sürüyor.')
            db.execute(
                "INSERT INTO jobs(id,operation,status,actor_id,site_id,result)"
                " VALUES(%s,%s,'queued',%s,%s,%s)",
                (job_id, RESTORE_OPERATION, user['id'], row['site_id'],
                 json.dumps({'status': 'queued', 'domain': hostname, 'mailbox': email,
                             'run_id': run_id, 'snapshot': run['snapshot']})))
        submit(job_id, {'job_id': job_id, 'run_id': run_id, 'snapshot': run['snapshot'],
                        'domain': hostname, 'local_part': box['local_part'],
                        'confirm': box['local_part']})
        audit('mail.restore.mailbox', user, domain=hostname, mailbox=email,
              run_id=run_id, job_id=job_id)
        return {'id': job_id, 'status': 'queued', 'mailbox': email,
                'url': '/domains/%s/mail/restores' % row['id']}

    @app.get('/domains/{domain_id}/mail/restores')
    def mailbox_restores(domain_id: str, limit: int = Query(20, ge=1, le=100),
                         user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            rows = db.execute(
                'SELECT id,status,created_at,updated_at,result FROM jobs'
                ' WHERE operation=%s AND result LIKE %s'
                ' ORDER BY created_at DESC LIMIT %s',
                (RESTORE_OPERATION, domain_pattern(row['hostname']), limit)).fetchall()
        jobs = []
        for item in rows:
            try:
                result = json.loads(item['result']) if item['result'] else {}
            except ValueError:
                result = {}
            if result.get('domain') != str(row['hostname']):
                continue
            view = safe_job_result(result)
            if item['status'] == 'queued':
                view['status'] = 'queued'
            jobs.append({'id': item['id'], 'status': item['status'],
                         'created_at': item['created_at'], 'updated_at': item['updated_at'],
                         'result': view})
        return {'jobs': jobs}

    return app
