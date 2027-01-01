"""Cross-module UI read surface: operations timeline, server statistics, profile.

Three small aggregates replace N browser fan-outs. Each one is bounded,
read-only and role-scoped in the database query, never in the client:

* ``GET /ui/operations`` merges the four existing histories (jobs, releases,
  backup runs, WAF soak audit) into one paged timeline. It deliberately does
  *not* re-implement the per-source endpoints: rows are selected from the same
  tables with the same visibility rule, capped at ``PER_SOURCE`` rows per
  source, merged, sorted and paged in Python. The response therefore carries a
  ``truncated`` flag instead of pretending to know an unbounded total.
* ``GET /admin/server/stats`` is the single superadmin read for the statistics
  page: exporter latest values + whitelisted series, bounded ``/proc`` process
  scan, ``systemctl is-active`` probe, capacity reservation, backup freshness,
  mail outbox counts and WAF block totals. The exporter URL is injected so the
  route never resolves a network address from request data.
* ``GET /auth/profile`` and ``GET /auth/sessions`` are self-scoped (the caller
  can only read its own row/sessions) and expose no token or hash.

The module never runs a root helper and never returns a credential, a helper
payload or an unredacted log line.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Query, Request

from backup_api import freshness as backup_freshness
from identity import digest
from monitoring_api import DEFAULT_EXPORTER, EXPORT_TIMEOUT, fetch_summary

PER_SOURCE = 400
MAX_PAGE_SIZE = 100
MAX_RESULT = 400
KINDS = ('job', 'deploy', 'backup', 'waf')
SERIES_METRICS = (
    'host_cpu_percent', 'host_mem_used_percent', 'host_swap_used_percent',
    'host_disk_used_percent', 'host_inode_used_percent',
    'host_load1', 'host_load5', 'host_load15',
    'host_uptime_seconds', 'host_mem_total_bytes', 'host_swap_total_bytes',
)
SERVICES = ('nginx', 'clp-nginx', 'postgresql@16-main', 'mariadb', 'docker',
            'cloudflared', 'cloudpanel-control', 'cloudpanel-metrics')
CLOUDFLARE_API_ENV = '/etc/cloudpanel-control/cloudflare.env'
CLOUDFLARE_TUNNEL_ENV = '/etc/cloudpanel-control/cloudflared.env'
RECOMMENDED_MIN, RECOMMENDED_MAX = 6, 8
PROCESS_LIMIT = 8
PROCESS_SCAN = 800

OPERATION_LABELS = {
    'configure-local-network': 'Yerel DNS ve TLS',
    'renew-local-network': 'Yerel sertifika yenileme',
    'deploy-release': 'Proje dağıtımı',
    'rollback-release': 'Sürüm geri alma',
    'provision-site': 'Yeni site kurulumu',
    'restart-node': 'Node yeniden başlatma',
    'reconcile': 'Demoları eşitleme',
    'deploy': 'Demoları dağıtma',
    'set-node-quota': 'Node profili',
    'create-database': 'Veritabanı oluşturma',
    'delete-database': 'Veritabanı silme',
    'rotate-database': 'Veritabanı parolası yenileme',
    'backup-run': 'Yedek alma',
    'verify-backup': 'Yedek doğrulama',
    'restore-site': 'Site geri yükleme',
    'restore-run': 'Yedekten geri yükleme',
    'restore-mailbox': 'Posta kutusu geri yükleme',
    'install-app': 'Uygulama kurulumu',
    'switch-site-type': 'Site türü değişikliği',
    'php-version': 'PHP sürümü değişikliği',
}
RELEASE_SOURCES = {'upload': 'dosya', 'zip': 'ZIP', 'git': 'Git', 'github': 'GitHub'}
BACKUP_TRIGGERS = {'schedule': 'zamanlanmış', 'manual': 'elle', 'customer': 'müşteri'}
KIND_LABELS = {'job': 'İşlem', 'deploy': 'Dağıtım', 'backup': 'Yedek',
               'waf': 'WAF'}
SIMPLE_RETRY = ('reconcile', 'deploy', 'restart-node', 'set-node-quota')
TERMINAL = ('succeeded', 'failed', 'ready', 'verified', 'pruned')


def _iso(value):
    if isinstance(value, datetime):
        return (value if value.tzinfo else
                value.replace(tzinfo=timezone.utc)).isoformat().replace(
                    '+00:00', 'Z')
    return value


def _bounded(value, limit=MAX_RESULT):
    text = value if isinstance(value, str) else json.dumps(
        value, ensure_ascii=True, separators=(',', ':')) if value is not None else ''
    return text[:limit]


def _payload(value):
    try:
        parsed = json.loads(value) if value else {}
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _date_param(value, name):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise HTTPException(422, 'Invalid %s date' % name) from None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _site_scope(user, column):
    if user.get('role') == 'superadmin' or user.get('legacy'):
        return 'TRUE', ()
    if user.get('role') == 'customer':
        return column + ' IN (SELECT s.id FROM sites s WHERE s.owner_id=%s)', (
            user.get('id'),)
    return (column + ' IN (SELECT s.id FROM sites s JOIN users u ON u.id=s.owner_id'
            ' WHERE u.reseller_id=%s)', (user.get('id'),))


def _duration(start, end):
    if not start or not end:
        return None
    try:
        return max(0, int((end - start).total_seconds() * 1000))
    except TypeError:
        return None


def operation_rows(db, user, filters, limit=PER_SOURCE):
    """Return (rows, truncated) for every history the caller may read."""
    kind = filters.get('kind')
    status = filters.get('status')
    actor = filters.get('actor')
    since = filters.get('since')
    until = filters.get('until')
    q = filters.get('q')
    rows = []
    truncated = False

    def add(where, values):
        nonlocal truncated
        result = db.execute(where, values).fetchall()
        if len(result) >= limit:
            truncated = True
        return result

    if kind in (None, 'job'):
        site_sql, site_params = _site_scope(user, 'j.site_id')
        clause = ["j.release_id IS NULL",
                  "j.operation NOT IN ('backup-run','verify-backup')", site_sql]
        values = list(site_params)
        if status:
            clause.append('j.status=%s')
            values.append(status)
        if actor:
            clause.append('au.username ILIKE %s')
            values.append('%' + actor + '%')
        if since:
            clause.append('j.created_at>=%s')
            values.append(since)
        if until:
            clause.append('j.created_at<=%s')
            values.append(until)
        if q:
            clause.append('s.domain ILIKE %s')
            values.append('%' + q + '%')
        job_rows = add(
            'SELECT j.id,j.operation,j.status,j.created_at,j.updated_at,'
            ' j.result,j.quota,j.site_id,s.domain AS site_domain,'
            ' au.username AS actor_username'
            ' FROM jobs j LEFT JOIN sites s ON s.id=j.site_id'
            ' LEFT JOIN users au ON au.id=j.actor_id'
            ' WHERE ' + ' AND '.join('(' + part + ')' for part in clause) +
            ' ORDER BY j.created_at DESC LIMIT %s', (*values, limit))
        for row in job_rows:
            payload = _payload(row.get('result'))
            error = payload.get('error') or payload.get('logs') or payload.get('stage')
            retry = _job_retry(row) if row['status'] == 'failed' else None
            row['_item'] = {
                'id': str(row['id']), 'kind': 'job',
                'type': row['operation'],
                'title': OPERATION_LABELS.get(row['operation'], row['operation']),
                'status': row['status'],
                'actor': row.get('actor_username'),
                'site': row.get('site_domain'),
                'created_at': _iso(row['created_at']),
                'finished_at': _iso(row['updated_at']) if row['status'] in TERMINAL else None,
                'duration_ms': _duration(row['created_at'], row['updated_at'])
                if row['status'] in TERMINAL else None,
                'error': _bounded(error, 300) if error else None,
                'detail_path': '/jobs/' + str(row['id']),
                'retry': retry,
                'meta': {'quota': row.get('quota')},
            }
        rows.extend(job_rows)

    if kind in (None, 'deploy'):
        site_sql, site_params = _site_scope(user, 'r.site_id')
        clause = [site_sql]
        values = list(site_params)
        if status:
            clause.append('r.state=%s')
            values.append(status)
        if actor:
            clause.append('au.username ILIKE %s')
            values.append('%' + actor + '%')
        if since:
            clause.append('r.created_at>=%s')
            values.append(since)
        if until:
            clause.append('r.created_at<=%s')
            values.append(until)
        if q:
            clause.append('s.domain ILIKE %s')
            values.append('%' + q + '%')
        deploy_rows = add(
            'SELECT r.id,r.site_id,r.source,r.state,r.stage,r.created_at,'
            ' r.logs,s.domain AS site_domain,au.username AS actor_username'
            ' FROM releases r JOIN sites s ON s.id=r.site_id'
            ' LEFT JOIN users au ON au.id=r.actor_id'
            ' WHERE ' + ' AND '.join('(' + part + ')' for part in clause) +
            ' ORDER BY r.created_at DESC LIMIT %s', (*values, limit))
        for row in deploy_rows:
            row['_item'] = {
                'id': str(row['id']), 'kind': 'deploy',
                'type': 'deploy-release' if row['source'] != 'rollback' else 'rollback-release',
                'title': 'Dağıtım · ' + RELEASE_SOURCES.get(row['source'], row['source']),
                'status': row['state'],
                'actor': row.get('actor_username'),
                'site': row.get('site_domain'),
                'created_at': _iso(row['created_at']),
                'finished_at': None,
                'duration_ms': None,
                'error': _bounded(row.get('logs'), 300) if row['state'] == 'failed' else None,
                'detail_path': '/sites/' + str(row['site_id']) + '/releases',
                'retry': None,
                'meta': {'stage': row.get('stage'), 'source': row.get('source')},
            }
        rows.extend(deploy_rows)

    # Backup runs and WAF soak are server-scoped: a reseller or customer would
    # otherwise learn about other tenants' capacity usage.
    privileged = user.get('role') == 'superadmin' or user.get('legacy')
    if kind in ('backup', 'waf') and not privileged:
        raise HTTPException(403, 'Operation type requires superadmin')

    if kind in (None, 'backup') and privileged:
        clause = ['TRUE']
        values = []
        if status:
            clause.append('b.status=%s')
            values.append(status)
        if actor:
            clause.append('au.username ILIKE %s')
            values.append('%' + actor + '%')
        if since:
            clause.append('b.started_at>=%s')
            values.append(since)
        if until:
            clause.append('b.started_at<=%s')
            values.append(until)
        if q:
            clause.append('FALSE')
        backup_rows = add(
            'SELECT b.id,b.status,b.trigger,b.target,b.started_at,b.finished_at,'
            ' b.duration_ms,b.bytes,b.artifact_count,b.retention_class,'
            ' b.error_code,b.error_detail,au.username AS actor_username'
            ' FROM backup_runs b LEFT JOIN users au ON au.id=b.actor_id'
            ' WHERE ' + ' AND '.join('(' + part + ')' for part in clause) +
            ' ORDER BY b.started_at DESC LIMIT %s', (*values, limit))
        for row in backup_rows:
            error = row.get('error_code')
            if row.get('error_detail'):
                error = '%s: %s' % (error or 'error', row['error_detail'])
            row['_item'] = {
                'id': str(row['id']), 'kind': 'backup',
                'type': 'backup-run',
                'title': 'Yedek · ' + BACKUP_TRIGGERS.get(row['trigger'], row['trigger']),
                'status': row['status'],
                'actor': row.get('actor_username'),
                'site': None,
                'created_at': _iso(row['started_at']),
                'finished_at': _iso(row['finished_at']),
                'duration_ms': row.get('duration_ms'),
                'error': _bounded(error, 300) if error else None,
                'detail_path': '/admin/backups/' + str(row['id']),
                'retry': {'method': 'POST', 'path': '/admin/backups/run',
                          'body': {}, 'label': 'Yedeklemeyi yeniden başlat'}
                if row['status'] == 'failed' else None,
                'meta': {'target': row.get('target'),
                         'bytes': int(row.get('bytes') or 0),
                         'artifacts': int(row.get('artifact_count') or 0),
                         'retention_class': row.get('retention_class')},
            }
        rows.extend(backup_rows)

    if kind in (None, 'waf') and privileged:
        clause = ['TRUE']
        values = []
        if status:
            clause.append('a.action=%s')
            values.append(status)
        if actor:
            clause.append('au.username ILIKE %s')
            values.append('%' + actor + '%')
        if since:
            clause.append('a.at>=%s')
            values.append(since)
        if until:
            clause.append('a.at<=%s')
            values.append(until)
        if q:
            clause.append('FALSE')
        waf_rows = add(
            'SELECT a.id,a.at,a.action,a.detail,au.username AS actor_username'
            ' FROM waf_soak_audit a LEFT JOIN users au ON au.id=a.actor'
            ' WHERE ' + ' AND '.join('(' + part + ')' for part in clause) +
            ' ORDER BY a.at DESC LIMIT %s', (*values, limit))
        for row in waf_rows:
            detail = row.get('detail') if isinstance(row.get('detail'), dict) else {}
            row['_item'] = {
                'id': str(row['id']), 'kind': 'waf',
                'type': 'waf-soak-' + row['action'],
                'title': 'WAF soak · ' + row['action'],
                'status': 'succeeded' if row['action'] != 'alert' else 'warning',
                'actor': row.get('actor_username'),
                'site': detail.get('host'),
                'created_at': _iso(row['at']),
                'finished_at': None,
                'duration_ms': None,
                'error': None,
                'detail_path': None,
                'retry': None,
                'meta': {'host': detail.get('host'),
                         'rule_id': detail.get('rule_id')},
            }
        rows.extend(waf_rows)

    return [row['_item'] for row in rows], truncated


def _job_retry(row):
    """Only endpoints that exist today are offered; no invented retry route."""
    operation, site_id = row['operation'], row.get('site_id')
    if operation == 'provision-site' and site_id:
        return {'method': 'POST', 'path': '/sites/%s/retry' % site_id,
                'body': None, 'label': 'Kurulumu yeniden dene'}
    if operation in SIMPLE_RETRY:
        body = {'operation': operation}
        if operation == 'set-node-quota':
            body['quota'] = row.get('quota') or 'micro'
        return {'method': 'POST', 'path': '/jobs', 'body': body,
                'label': 'Yeniden dene'}
    return None


# ------------------------------------------------- command palette / task bar
#
# ``GET /ui/search`` and ``GET /ui/operations/active`` feed the Ctrl+K palette
# and the top-bar task indicator. Both build their WHERE clause from the same
# ownership rules as the list endpoints (subscription_api._scope for
# subscriptions/domains, the counts_for site filter for sites, databases and
# mail, customer_api.scope for customers) and never trust a client filter.

SEARCH_LIMIT = 6
SEARCH_MAX_LIMIT = 10
SEARCH_MIN_CHARS = 2
ACTIVE_JOB_STATES = ('queued', 'running', 'pending', 'provisioning')
DONE_JOB_STATES = ('succeeded', 'failed', 'ready')
ACTIVE_WINDOW_HOURS = 24
RECENT_WINDOW_SECONDS = 600
ACTIVE_LIMIT = 30
RECENT_LIMIT = 20
WP_LABELS = {'install': 'WordPress kurulumu', 'update': 'WordPress güncelleme',
             'scan': 'WordPress taraması', 'backup': 'WordPress yedeği',
             'restore': 'WordPress geri yükleme',
             'clone-staging': 'WordPress hazırlık kopyası'}
EXTRA_LABELS = {'backup-run': 'Yedek alma', 'restore-site': 'Site geri yükleme',
                'restore-run': 'Yedekten geri yükleme',
                'install-app': 'Uygulama kurulumu',
                'php-version': 'PHP sürümü değişikliği'}
_DOMAIN_ORDER = ("CASE d.kind WHEN 'primary' THEN 0 WHEN 'addon' THEN 1"
                 " WHEN 'subdomain' THEN 2 ELSE 3 END")


def _privileged(user):
    return user.get('role') == 'superadmin' or bool(user.get('legacy'))


def tenant_scope(user):
    """(sub_sql, sub_params, site_sql, site_params) for the caller.

    ``sub`` is the subscriptions alias and ``s`` the sites alias. An unknown
    role gets ``FALSE`` so a future role never inherits a wider view.
    """
    if _privileged(user):
        return 'TRUE', (), 'TRUE', ()
    role, uid = user.get('role'), user.get('id')
    if not uid:
        return 'FALSE', (), 'FALSE', ()
    if role == 'reseller':
        return ('sub.reseller_id=%s', (uid,),
                's.owner_id IN (SELECT id FROM users WHERE reseller_id=%s)', (uid,))
    if role == 'customer':
        return 'sub.owner_user_id=%s', (uid,), 's.owner_id=%s', (uid,)
    return 'FALSE', (), 'FALSE', ()


def _like(q):
    return '%' + q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'


def _prefix(q):
    return q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'


def search_groups(db, user, q, limit=SEARCH_LIMIT):
    """Role-scoped grouped hits; each group holds at most ``limit`` items."""
    q = (q or '').strip()[:64]
    if len(q) < SEARCH_MIN_CHARS:
        return []
    like, prefix = _like(q), _prefix(q)
    sub_sql, sub_p, site_sql, site_p = tenant_scope(user)
    privileged = _privileged(user)
    role = user.get('role')
    take = limit + 1
    groups = []

    def group(key, label, rows, build):
        items = [build(row) for row in rows[:limit]]
        if items:
            groups.append({'key': key, 'label': label, 'items': items,
                           'more': len(rows) > limit})

    rows = db.execute(
        'SELECT d.id,d.hostname::text AS hostname,d.kind,d.status,'
        ' u.username AS owner FROM domains d'
        ' JOIN subscriptions sub ON sub.id=d.subscription_id'
        ' LEFT JOIN users u ON u.id=sub.owner_user_id'
        " WHERE d.status<>'deleted' AND sub.status<>'deleted' AND (" + sub_sql + ')'
        ' AND d.hostname::text ILIKE %s'
        ' ORDER BY CASE WHEN d.hostname::text ILIKE %s THEN 0 ELSE 1 END,'
        ' d.hostname LIMIT %s', (*sub_p, like, prefix, take)).fetchall()
    kinds = {'primary': 'Birincil', 'addon': 'Ek alan adı',
             'subdomain': 'Alt alan adı', 'alias': 'Takma ad'}
    group('domains', 'Alan adları', rows, lambda r: {
        'id': str(r['id']), 'label': r['hostname'],
        'sub': ' · '.join(x for x in (kinds.get(r['kind'], r['kind']),
                                      r.get('owner') if role != 'customer' else None) if x),
        'status': r['status'],
        'route': {'page': 'domains', 'id': str(r['id'])}})

    # A customer owns every subscription it sees; matching its own username
    # would list all of them for any query.
    owner_match, owner_p = ((' OR u.username ILIKE %s', (like,))
                            if role != 'customer' else ('', ()))
    rows = db.execute(
        'SELECT sub.id,sub.status,pd.hostname::text AS hostname,'
        ' u.username AS owner,p.name AS plan_name FROM subscriptions sub'
        ' LEFT JOIN domains pd ON pd.id=sub.primary_domain_id'
        ' LEFT JOIN users u ON u.id=sub.owner_user_id'
        ' LEFT JOIN service_plans p ON p.key=sub.plan_key'
        " WHERE sub.status<>'deleted' AND (" + sub_sql + ')'
        ' AND (pd.hostname::text ILIKE %s' + owner_match + ')'
        ' ORDER BY CASE WHEN pd.hostname::text ILIKE %s THEN 0 ELSE 1 END,'
        ' pd.hostname,sub.id LIMIT %s',
        (*sub_p, like, *owner_p, prefix, take)).fetchall()
    group('subscriptions', 'Abonelikler', rows, lambda r: {
        'id': str(r['id']), 'label': r.get('hostname') or str(r['id'])[:8],
        'sub': ' · '.join(x for x in (r.get('owner') if role != 'customer' else None,
                                      r.get('plan_name')) if x),
        'status': r['status'],
        'route': {'page': 'subscriptions', 'id': str(r['id'])}})

    if privileged or role == 'reseller':
        if privileged:
            owner_sql, owner_p = 'TRUE', ()
        else:
            owner_sql, owner_p = 'u.reseller_id=%s', (user.get('id'),)
        rows = db.execute(
            'SELECT u.id,u.username,u.contact_name,u.company,u.email,u.enabled'
            " FROM users u WHERE u.role='customer' AND u.deleted_at IS NULL"
            ' AND (' + owner_sql + ') AND (u.username ILIKE %s OR u.contact_name ILIKE %s'
            ' OR u.company ILIKE %s OR u.email ILIKE %s)'
            ' ORDER BY CASE WHEN u.username ILIKE %s THEN 0 ELSE 1 END,u.username'
            ' LIMIT %s', (*owner_p, like, like, like, like, prefix, take)).fetchall()
        group('customers', 'Müşteriler', rows, lambda r: {
            'id': str(r['id']), 'label': r.get('contact_name') or r.get('company') or r['username'],
            'sub': ' · '.join(x for x in (r['username'], r.get('email')) if x),
            'status': 'active' if r.get('enabled') else 'disabled',
            'route': {'page': 'customers', 'id': str(r['id'])}})

    if privileged:
        rows = db.execute(
            'SELECT u.id,u.username,u.contact_name,u.company,u.email,u.enabled'
            " FROM users u WHERE u.role='reseller' AND u.deleted_at IS NULL"
            ' AND (u.username ILIKE %s OR u.contact_name ILIKE %s'
            ' OR u.company ILIKE %s OR u.email ILIKE %s)'
            ' ORDER BY CASE WHEN u.username ILIKE %s THEN 0 ELSE 1 END,u.username'
            ' LIMIT %s', (like, like, like, like, prefix, take)).fetchall()
        group('resellers', 'Bayiler', rows, lambda r: {
            'id': str(r['id']), 'label': r.get('contact_name') or r.get('company') or r['username'],
            'sub': ' · '.join(x for x in (r['username'], r.get('email')) if x),
            'status': 'active' if r.get('enabled') else 'disabled',
            'route': {'page': 'resellers', 'id': str(r['id'])}})

    # Mail: a mail domain is visible through its site or through a live
    # hostname of a visible subscription (same rule as /ui/counts).
    if privileged:
        mail_sql, mail_p = 'TRUE', ()
    else:
        mail_sql = ('md.site_id IN (SELECT s.id FROM sites s WHERE ' + site_sql + ')'
                    ' OR md.domain IN (SELECT d.hostname::text FROM domains d'
                    ' JOIN subscriptions sub ON sub.id=d.subscription_id'
                    " WHERE d.status<>'deleted' AND sub.status<>'deleted' AND ("
                    + sub_sql + '))')
        mail_p = (*site_p, *sub_p)
    rows = db.execute(
        'SELECT m.id,m.local_part,md.domain,m.active,'
        ' (SELECT d.id FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id'
        "  WHERE d.hostname::text=md.domain AND d.status<>'deleted'"
        "  AND sub.status<>'deleted' AND (" + sub_sql + ') LIMIT 1) AS domain_ref'
        ' FROM mailboxes m JOIN mail_domains md ON md.id=m.domain_id'
        ' WHERE (' + mail_sql + ") AND (m.local_part || '@' || md.domain) ILIKE %s"
        " ORDER BY CASE WHEN (m.local_part || '@' || md.domain) ILIKE %s THEN 0 ELSE 1 END,"
        ' md.domain,m.local_part LIMIT %s',
        (*sub_p, *mail_p, like, prefix, take)).fetchall()
    group('mailboxes', 'Posta kutuları', rows, lambda r: {
        'id': str(r['id']), 'label': r['local_part'] + '@' + r['domain'],
        'sub': 'Posta kutusu' + ('' if r.get('active') else ' · kapalı'),
        'status': 'active' if r.get('active') else 'disabled',
        'route': ({'page': 'domains', 'id': str(r['domain_ref']), 'tab': 'mail'}
                  if r.get('domain_ref') else
                  {'page': 'mail'} if privileged else None)})

    rows = db.execute(
        'SELECT sd.id,sd.name,sd.username,sd.status,s.subscription_id,'
        ' coalesce((SELECT d.hostname::text FROM domains d WHERE d.site_id=s.id'
        "  AND d.kind<>'alias' AND d.status<>'deleted' ORDER BY " + _DOMAIN_ORDER +
        '  LIMIT 1),s.domain) AS hostname'
        ' FROM site_databases sd JOIN sites s ON s.id=sd.site_id'
        " WHERE sd.status<>'deleted' AND (" + site_sql + ')'
        ' AND (sd.name ILIKE %s OR sd.username ILIKE %s)'
        ' ORDER BY CASE WHEN sd.name ILIKE %s THEN 0 ELSE 1 END,sd.name LIMIT %s',
        (*site_p, like, like, prefix, take)).fetchall()
    group('databases', 'Veritabanları', rows, lambda r: {
        'id': str(r['id']), 'label': r['name'],
        'sub': ' · '.join(x for x in ('MariaDB', r.get('hostname')) if x),
        'status': r['status'],
        'route': ({'page': 'subscriptions', 'id': str(r['subscription_id']),
                   'tab': 'databases'} if r.get('subscription_id') else
                  {'page': 'databases'})})
    return groups


def _job_state(status):
    if status in ('queued', 'pending'):
        return 'queued'
    if status in ('running', 'provisioning'):
        return 'running'
    if status in ('succeeded', 'ready'):
        return 'succeeded'
    return 'failed'


def _wp_state(status):
    if status == 'running':
        return 'running'
    return 'succeeded' if status == 'ok' else 'failed'


def active_operations(db, user, recent_seconds=RECENT_WINDOW_SECONDS):
    """(active, recent) operations of the caller's scope.

    Jobs (every queued/running job, including deploys and customer backups,
    which all write a ``jobs`` row) and WordPress operations. A caller sees an
    operation on a site it may read, or one it started itself.
    """
    privileged = _privileged(user)
    uid = user.get('id')
    if privileged:
        job_sql, job_p = 'TRUE', ()
        wp_sql, wp_p = 'TRUE', ()
    else:
        site_sql, site_p = _site_scope(user, 'j.site_id')
        if user.get('role') not in ('reseller', 'customer') or not uid:
            return [], []
        job_sql, job_p = '(' + site_sql + ') OR j.actor_id=%s', (*site_p, uid)
        wsite_sql, wsite_p = _site_scope(user, 'w.site_id')
        wp_sql, wp_p = '(' + wsite_sql + ') OR w.created_by=%s', (*wsite_p, uid)

    job_select = (
        'SELECT j.id,j.operation,j.status,j.created_at,j.updated_at,j.result,'
        ' j.site_id,s.domain AS site_domain,r.stage AS release_stage,'
        ' (SELECT d.id FROM domains d WHERE d.site_id=j.site_id'
        "  AND d.kind<>'alias' AND d.status<>'deleted' ORDER BY " + _DOMAIN_ORDER +
        '  LIMIT 1) AS domain_ref'
        ' FROM jobs j LEFT JOIN sites s ON s.id=j.site_id'
        ' LEFT JOIN releases r ON r.id=j.release_id'
        ' WHERE (' + job_sql + ') AND ')
    active_jobs = db.execute(
        job_select + 'j.status = ANY(%s)'
        " AND j.created_at >= now() - %s * interval '1 hour'"
        ' ORDER BY j.created_at DESC LIMIT %s',
        (*job_p, list(ACTIVE_JOB_STATES), ACTIVE_WINDOW_HOURS, ACTIVE_LIMIT)).fetchall()
    recent_jobs = db.execute(
        job_select + 'j.status = ANY(%s)'
        " AND j.updated_at >= now() - %s * interval '1 second'"
        ' ORDER BY j.updated_at DESC LIMIT %s',
        (*job_p, list(DONE_JOB_STATES), int(recent_seconds), RECENT_LIMIT)).fetchall()

    wp_select = (
        'SELECT w.id,w.type,w.status,w.created_at,w.finished_at,w.log_tail,'
        ' s.domain AS site_domain,coalesce(w.domain_id,(SELECT d.id FROM domains d'
        "  WHERE d.site_id=w.site_id AND d.kind<>'alias' AND d.status<>'deleted'"
        '  ORDER BY ' + _DOMAIN_ORDER + ' LIMIT 1)) AS domain_ref'
        ' FROM wp_operations w JOIN sites s ON s.id=w.site_id'
        ' WHERE (' + wp_sql + ') AND ')
    active_wp = db.execute(
        wp_select + "w.status='running'"
        " AND w.created_at >= now() - %s * interval '1 hour'"
        ' ORDER BY w.created_at DESC LIMIT %s',
        (*wp_p, ACTIVE_WINDOW_HOURS, ACTIVE_LIMIT)).fetchall()
    recent_wp = db.execute(
        wp_select + "w.status<>'running' AND w.finished_at IS NOT NULL"
        " AND w.finished_at >= now() - %s * interval '1 second'"
        ' ORDER BY w.finished_at DESC LIMIT %s',
        (*wp_p, int(recent_seconds), RECENT_LIMIT)).fetchall()

    def job_item(row):
        payload = _payload(row.get('result'))
        state = _job_state(row['status'])
        op = row['operation']
        stage = row.get('release_stage') or payload.get('stage')
        progress = payload.get('progress')
        if not isinstance(progress, (int, float)) or isinstance(progress, bool) \
                or not 0 <= progress <= 100:
            progress = None
        error = None
        if state == 'failed':
            error = payload.get('error') or payload.get('stage')
        if row.get('domain_ref'):
            route = {'page': 'domains', 'id': str(row['domain_ref'])}
        elif privileged and op in ('backup-run', 'verify-backup', 'restore-run'):
            route = {'page': 'backups'}
        elif privileged or user.get('role') == 'reseller':
            route = {'page': 'jobs'}
        else:
            route = None
        done = state in ('succeeded', 'failed')
        return {
            'id': 'job:' + str(row['id']), 'kind': 'job', 'type': op,
            'title': OPERATION_LABELS.get(op) or EXTRA_LABELS.get(op) or op,
            'state': state, 'status': row['status'],
            'site': row.get('site_domain'),
            'stage': _bounded(stage, 60) if isinstance(stage, str) and stage else None,
            'progress': progress,
            'created_at': _iso(row['created_at']),
            'finished_at': _iso(row['updated_at']) if done else None,
            'error': _bounded(error, 200) if error else None,
            'route': route,
        }

    def wp_item(row):
        state = _wp_state(row['status'])
        return {
            'id': 'wp:' + str(row['id']), 'kind': 'wordpress', 'type': row['type'],
            'title': WP_LABELS.get(row['type'], 'WordPress işlemi'),
            'state': state, 'status': row['status'],
            'site': row.get('site_domain'), 'stage': None, 'progress': None,
            'created_at': _iso(row['created_at']),
            'finished_at': _iso(row.get('finished_at')),
            'error': _bounded(row.get('log_tail'), 200)
            if state == 'failed' and row.get('log_tail') else None,
            'route': {'page': 'domains', 'id': str(row['domain_ref']), 'tab': 'wordpress'}
            if row.get('domain_ref') else None,
        }

    active = [job_item(r) for r in active_jobs] + [wp_item(r) for r in active_wp]
    recent = [job_item(r) for r in recent_jobs] + [wp_item(r) for r in recent_wp]
    active.sort(key=lambda item: item.get('created_at') or '', reverse=True)
    recent.sort(key=lambda item: item.get('finished_at') or '', reverse=True)
    return active[:ACTIVE_LIMIT], recent[:RECENT_LIMIT]


def _metrics_view(summary):
    series = []
    latest = {}
    for item in (summary or {}).get('series') or []:
        name = item.get('name')
        if name not in SERIES_METRICS:
            continue
        labels = item.get('labels') or {}
        points = item.get('points') or []
        clean = []
        for point in points:
            if isinstance(point, (list, tuple)) and len(point) == 2:
                clean.append([point[0], point[1]])
        series.append({'name': name, 'labels': labels, 'points': clean,
                       'last': item.get('last'), 'min': item.get('min'),
                       'max': item.get('max')})
        if name in ('host_cpu_percent', 'host_disk_used_percent') and labels:
            preferred = labels.get('core') == 'all' or labels.get('mount') == '/'
            if name in latest and not preferred:
                continue
        latest[name] = item.get('last')
    return series, latest


def _read_processes(proc_root='/proc', limit=PROCESS_LIMIT):
    """Bounded RSS scan: ``/proc/<pid>/status`` only, never ``cmdline``."""
    found = []
    try:
        names = os.listdir(proc_root)
    except OSError:
        return found
    scanned = 0
    for name in names:
        if not name.isdigit():
            continue
        scanned += 1
        if scanned > PROCESS_SCAN:
            break
        try:
            with open(os.path.join(proc_root, name, 'status'),
                      encoding='utf-8', errors='replace') as handle:
                label, rss = '', 0
                for line in handle:
                    if line.startswith('Name:'):
                        label = line.split(':', 1)[1].strip()[:32]
                    elif line.startswith('VmRSS:'):
                        rss = int(line.split(':', 1)[1].strip().split()[0])
                        break
        except (OSError, ValueError, IndexError):
            continue
        if label and rss:
            found.append({'pid': int(name), 'name': label, 'rss_kb': rss})
    found.sort(key=lambda item: -item['rss_kb'])
    return found[:limit]


def _default_service_probe(name):
    try:
        result = subprocess.run(['systemctl', 'is-active', name],
                                capture_output=True, timeout=3, check=False,
                                text=True)
    except (OSError, subprocess.SubprocessError):
        return 'unknown'
    value = (result.stdout or '').strip().splitlines()
    return value[0] if value else ('active' if result.returncode == 0 else 'unknown')


def _env_present(path):
    try:
        return os.path.isfile(path)
    except OSError:
        return False


def install_ui(app, connect, authenticate, superadmin, fetch=None,
               exporter_url=None, clock=None, proc_root='/proc',
               service_probe=None):
    """Mount the read-only cross-module surface. ``app.py`` wires it only."""
    exporter = (exporter_url or DEFAULT_EXPORTER).rstrip('/')
    fetch = fetch or fetch_summary
    now = clock or (lambda: datetime.now(timezone.utc))
    probe = service_probe or _default_service_probe

    def scope(user):
        if user.get('role') != 'superadmin' and not user.get('legacy'):
            raise HTTPException(403, 'Superadmin required')

    @app.get('/ui/operations')
    def operations(kind: str | None = Query(default=None, max_length=16),
                   status: str | None = Query(default=None, max_length=24),
                   actor: str | None = Query(default=None, max_length=64),
                   q: str | None = Query(default=None, max_length=64),
                   date_from: str | None = Query(default=None, max_length=32),
                   date_to: str | None = Query(default=None, max_length=32),
                   page: int = Query(default=1, ge=1),
                   page_size: int = Query(default=25, ge=1, le=MAX_PAGE_SIZE),
                   user=Depends(authenticate)):
        if kind and kind not in KINDS:
            raise HTTPException(422, 'Unknown operation type')
        filters = {'kind': kind, 'status': status, 'actor': actor, 'q': q,
                   'since': _date_param(date_from, 'from'),
                   'until': _date_param(date_to, 'to')}
        with connect() as db:
            items, truncated = operation_rows(db, user, filters)
        items.sort(key=lambda item: item.get('created_at') or '', reverse=True)
        total = len(items)
        pages = max(1, (total + page_size - 1) // page_size)
        if page > pages:
            page = pages
        start = (page - 1) * page_size
        return {
            'items': items[start:start + page_size],
            'page': page, 'page_size': page_size, 'total': total,
            'pages': pages, 'truncated': truncated,
            'source_limit': PER_SOURCE,
            'kinds': [{'key': key, 'label': KIND_LABELS[key]} for key in KINDS],
            'generated_at': _iso(now()),
        }

    @app.get('/ui/search')
    def ui_search(q: str = Query(default='', max_length=64),
                  limit: int = Query(default=SEARCH_LIMIT, ge=1, le=SEARCH_MAX_LIMIT),
                  user=Depends(authenticate)):
        """Grouped, role-scoped hits for the command palette (min 2 chars)."""
        text = (q or '').strip()
        if len(text) < SEARCH_MIN_CHARS:
            return {'q': text, 'groups': [], 'limit': limit,
                    'min_chars': SEARCH_MIN_CHARS}
        with connect() as db:
            groups = search_groups(db, user, text, limit)
        return {'q': text, 'groups': groups, 'limit': limit,
                'min_chars': SEARCH_MIN_CHARS}

    @app.get('/ui/operations/active')
    def operations_active(user=Depends(authenticate)):
        """Running/queued operations plus those finished in the last minutes."""
        with connect() as db:
            active, recent = active_operations(db, user)
        return {'active': active, 'recent': recent, 'count': len(active),
                'recent_window_s': RECENT_WINDOW_SECONDS,
                'poll_s': 5 if active else 30,
                'generated_at': _iso(now())}

    @app.get('/admin/server/stats')
    def server_stats(range: str = Query('1h', pattern='^(1h|24h|7d)$'),
                     user=Depends(authenticate)):
        scope(user)
        summary = fetch(exporter + '/summary?range=' + range, EXPORT_TIMEOUT)
        series, latest = _metrics_view(summary)
        with connect() as db:
            # Capacity counts every reserved runtime, including the legacy demo
            # rows whose ``kind`` is NULL; the admission check in app.py sums the
            # same rows, so the gauge and the budget cannot disagree.
            capacity = db.execute(
                "SELECT count(*) FILTER (WHERE coalesce(state,'ready')"
                " NOT IN ('deleted','failed'))::int AS sites,"
                " coalesce(sum(ram_mb),0)::int AS ram_mb,"
                " coalesce(sum(cpu_millis),0)::int AS cpu_millis FROM sites").fetchone()
            runs = db.execute(
                'SELECT status,started_at,finished_at,error_code FROM backup_runs'
                ' ORDER BY started_at DESC LIMIT 30').fetchall()
            try:
                mail = {row['status']: int(row['n']) for row in db.execute(
                    'SELECT status,count(*) AS n FROM mail_outbox GROUP BY status')}
                oldest = db.execute(
                    "SELECT extract(epoch FROM now()-min(created_at)) AS age"
                    " FROM mail_outbox WHERE status='pending'").fetchone()
                oldest_pending = int(oldest['age']) if oldest and oldest['age'] else 0
            except Exception:
                mail, oldest_pending = {}, 0
            try:
                waf = db.execute(
                    "SELECT coalesce(sum(blocked),0)::bigint AS blocked,"
                    " coalesce(sum(hits),0)::bigint AS hits FROM waf_rule_hits"
                    " WHERE bucket_start >= now()-interval '24 hours'").fetchone()
                exceptions = db.execute(
                    "SELECT count(*)::int AS n FROM waf_exceptions"
                    " WHERE active AND expires_at>now()").fetchone()['n']
            except Exception:
                waf, exceptions = {'blocked': 0, 'hits': 0}, 0
        try:
            disk = shutil.disk_usage('/')
            disk_view = {'total_bytes': disk.total, 'free_bytes': disk.free,
                         'used_percent': round(100.0 * disk.used / disk.total, 2)
                         if disk.total else None}
        except OSError:
            disk_view = {'total_bytes': 0, 'free_bytes': 0, 'used_percent': None}
        return {
            'range': range,
            'generated_at': _iso(now()),
            'exporter': 'up' if summary is not None else 'down',
            'host': {
                'hostname': platform.node(),
                'kernel': platform.release(),
                'platform': platform.system(),
                'uptime_seconds': latest.get('host_uptime_seconds'),
            },
            'latest': latest,
            'series': series,
            'services': [{'name': name, 'state': probe(name)} for name in SERVICES],
            'processes': _read_processes(proc_root),
            'disk': disk_view,
            'capacity': {
                'sites': int(capacity['sites'] or 0),
                'reserved_ram_mb': int(capacity['ram_mb'] or 0),
                'reserved_cpu_millis': int(capacity['cpu_millis'] or 0),
                'recommended_min': RECOMMENDED_MIN,
                'recommended_max': RECOMMENDED_MAX,
            },
            'backup': backup_freshness([dict(row) for row in runs], now=now()),
            'mail': {'queue': mail, 'oldest_pending_seconds': oldest_pending},
            'waf': {'blocked_24h': int(waf['blocked'] or 0),
                    'hits_24h': int(waf['hits'] or 0),
                    'exceptions_active': int(exceptions or 0)},
            'cloudflare': {
                'api_token_configured': _env_present(CLOUDFLARE_API_ENV),
                'tunnel_token_configured': _env_present(CLOUDFLARE_TUNNEL_ENV),
            },
        }

    @app.get('/admin/wordpress')
    def admin_wordpress(user=Depends(authenticate)):
        """One bounded read for the WordPress page: every detected install with
        the latest scan summary and an update flag. The query joins the durable
        bookkeeping table only; it never calls the WP helper per row."""
        scope(user)
        with connect() as db:
            rows = db.execute(
                'SELECT w.site_id, w.detected, w.version, w.locale, w.updated_at,'
                " COALESCE(w.last_scan->>'checked_at',"
                " to_char(w.updated_at,'YYYY-MM-DD\"T\"HH24:MI:SSOF')) AS last_scan,"
                " COALESCE(w.domain_id::text, (SELECT d2.id::text FROM domains d2"
                "   WHERE d2.site_id=w.site_id AND d2.status<>'deleted'"
                "   ORDER BY (d2.kind='primary') DESC, d2.created_at LIMIT 1)) AS domain_id,"
                ' COALESCE(d.hostname::text, s.domain) AS hostname,'
                ' s.domain AS site_domain, s.kind, s.state,'
                ' scan.pending AS pending_updates, scan.core_update'
                ' FROM site_wordpress w JOIN sites s ON s.id=w.site_id'
                ' LEFT JOIN domains d ON d.id=w.domain_id'
                ' LEFT JOIN LATERAL ('
                '   SELECT count(*) FILTER (WHERE f->>\'id\' LIKE \'%update%\') AS pending,'
                '          max(f->>\'detail\') FILTER (WHERE f->>\'id\'=\'core_update\') AS core_update'
                '   FROM wp_scan_results r CROSS JOIN LATERAL jsonb_array_elements(r.findings) f'
                '   WHERE r.site_id=w.site_id AND r.id=('
                '     SELECT max(id) FROM wp_scan_results x WHERE x.site_id=w.site_id)'
                ' ) scan ON true'
                ' WHERE w.detected ORDER BY hostname LIMIT 500').fetchall()
        installs = []
        for row in rows:
            pending = row['pending_updates']
            installs.append({
                'site_id': row['site_id'],
                'domain_id': row['domain_id'],
                'hostname': row['hostname'],
                'site_domain': row['site_domain'],
                'kind': row['kind'],
                'state': row['state'],
                'version': row['version'] or '',
                'locale': row['locale'] or '',
                'last_scan': row['last_scan'],
                'update_available': None if pending is None else bool(pending),
                'pending_updates': None if pending is None else int(pending),
                'core_update': row['core_update'],
            })
        return {'installs': installs, 'total': len(installs),
                'generated_at': _iso(now())}

    @app.get('/auth/profile')
    def profile(request: Request, user=Depends(authenticate)):
        if user.get('legacy'):
            raise HTTPException(400, 'A user session is required')
        with connect() as db:
            row = db.execute(
                'SELECT id,username,role,reseller_id,enabled,created_at'
                ' FROM users WHERE id=%s', (user['id'],)).fetchone()
            if not row:
                raise HTTPException(401, 'Invalid authentication')
            last = db.execute(
                "SELECT created_at,ip FROM auth_events WHERE user_id=%s"
                " AND type IN ('login_success','2fa_verify_success')"
                " ORDER BY created_at DESC LIMIT 1",
                (user['id'],)).fetchone()
            sessions = db.execute(
                'SELECT count(*)::int AS n FROM sessions WHERE user_id=%s'
                ' AND expires_at>now()', (user['id'],)).fetchone()['n']
            mfa = db.execute(
                'SELECT confirmed_at FROM user_totp WHERE user_id=%s',
                (user['id'],)).fetchone()
        return {
            'user': {'id': row['id'], 'username': row['username'],
                     'role': row['role'], 'reseller_id': row['reseller_id'],
                     'enabled': bool(row['enabled']),
                     'created_at': _iso(row['created_at']),
                     'email': None},
            'last_login': {'at': _iso(last['created_at']), 'ip': last['ip']}
            if last else None,
            'sessions': int(sessions),
            'mfa': {'enabled': bool(mfa and mfa['confirmed_at'])},
        }

    @app.get('/auth/sessions')
    def sessions(request: Request, user=Depends(authenticate)):
        if user.get('legacy'):
            raise HTTPException(400, 'A user session is required')
        token = ''
        header = request.headers.get('authorization') or ''
        if header.lower().startswith('bearer '):
            token = header.split(' ', 1)[1].strip()
        if not token:
            token = request.cookies.get('control_session', '')
        current_hash = digest(token) if token else None
        with connect() as db:
            rows = db.execute(
                'SELECT created_at,expires_at,token_hash FROM sessions'
                ' WHERE user_id=%s AND expires_at>now()'
                ' ORDER BY created_at DESC LIMIT 50', (user['id'],)).fetchall()
        return {'sessions': [{
            'id': str(index),
            'created_at': _iso(row['created_at']),
            'expires_at': _iso(row['expires_at']),
            'current': bool(current_hash) and row['token_hash'] == current_hash,
        } for index, row in enumerate(rows)], 'total': len(rows)}

    return operations, server_stats


__all__ = ['install_ui', 'operation_rows', 'PER_SOURCE', 'search_groups',
           'active_operations', 'tenant_scope']
