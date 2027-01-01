"""Hard per-subscription disk quota (ext4 project quotas), control-plane side.

One ext4 project id per subscription (`subscriptions.quota_project`, >= 10000).
Every site home of the subscription and, for container/release sites,
``/opt/cloudpanel-sites/<id>`` and ``/opt/cloudpanel-releases/<id>`` carry that
id, so the plan's ``max_disk_mb`` is one pool shared by all of its sites. The
kernel enforces ``max_disk_mb * HEADROOM`` (EDQUOT for site users and PHP-FPM;
root-run deploy/restore bypass it). Alerts and the percentage shown in the
panel are measured against ``max_disk_mb`` itself. Databases and mail are not
counted.

The only root boundary is ``/usr/local/sbin/cloudpanel-quota <verb>`` (JSON on
stdin and stdout, exact verbs). When the feature is not active on the host
(``status`` -> inactive, helper missing, ``CONTROL_QUOTA=off``) everything keeps
working with the old soft behaviour; a helper failure never fails a
provisioning, it is logged, audited and retried by ``reconcile``.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import threading
import time

from limits_core import disk_limit_mb

HELPER = '/usr/local/sbin/cloudpanel-quota'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
VERBS = ('status', 'assign', 'limit', 'clear', 'report')
HEADROOM = 1.05
PROJECT_MIN = 10000
ASSIGN_BATCH = 60
# Inode wall: protection against inode exhaustion, deliberately generous so a
# node_modules tree or a WordPress install is never the thing that trips it.
INODES_PER_MB = 500
INODES_FLOOR = 200000
ALERT_LEVELS = (100, 90, 80)
ALERT_RULE = 'disk_quota'
REPORT_TTL = 20
UUID_RE = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
log = logging.getLogger(__name__)


class QuotaError(RuntimeError):
    """The helper ran and reported a failure (or returned garbage)."""


def enabled():
    """Off by ``CONTROL_QUOTA=off`` and always under pytest: a test run on a
    host that has the real helper must never tag trees or set kernel limits."""
    if os.environ.get('PYTEST_CURRENT_TEST'):
        return False
    return os.environ.get('CONTROL_QUOTA', 'on') != 'off'


def invoke_quota_helper(verb, payload=None, timeout=120):
    """One exact helper verb. ``None`` when the feature is switched off or the
    helper is not installed on this host (treated as inactive by callers)."""
    if verb not in VERBS:
        raise ValueError('unknown quota verb')
    if not enabled() or not os.path.exists(HELPER):
        return None
    try:
        result = subprocess.run(
            ['/usr/bin/sudo', '-n', HELPER, verb],
            input=json.dumps(payload or {}, separators=(',', ':')).encode(),
            capture_output=True, timeout=timeout, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        raise QuotaError('quota helper could not be started') from None
    try:
        data = json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        raise QuotaError('quota helper returned invalid JSON') from None
    if result.returncode or not isinstance(data, dict) or data.get('status') == 'failed':
        message = data.get('error') if isinstance(data, dict) else None
        raise QuotaError(str(message or 'quota helper failed')[:200])
    return data


def call(verb, payload=None):
    """Indirection tests replace (``quota.invoke_quota_helper``)."""
    data = invoke_quota_helper(verb, payload)
    if data is None:
        return {'status': 'inactive'}
    return data


# ------------------------------------------------------------------ helpers

def hard_limit_mb(max_disk_mb):
    """Kernel hard limit for a plan value: plan * 1.05 rounded up; 0 = unlimited."""
    value = int(max_disk_mb or 0)
    if value <= 0:
        return 0
    return (value * 105 + 99) // 100


def inode_limit(max_disk_mb):
    value = int(max_disk_mb or 0)
    if value <= 0:
        return 0
    return max(INODES_FLOOR, value * INODES_PER_MB)


def site_user(site_id):
    return 'ks' + str(site_id).replace('-', '')[:18]


def site_paths(site_id):
    """Trees that belong to one site. Legacy non-UUID demo ids are not tagged."""
    site_id = str(site_id or '')
    if not UUID_RE.match(site_id):
        return []
    return ['/home/' + site_user(site_id),
            '/opt/cloudpanel-sites/' + site_id,
            '/opt/cloudpanel-releases/' + site_id]


def valid_project(project):
    return isinstance(project, int) and not isinstance(project, bool) and project >= PROJECT_MIN


def level_for(used_bytes, limit_mb):
    """Highest alert level (80/90/100) reached against the plan value; 0 if none
    or unlimited."""
    limit = int(limit_mb or 0) * 1048576
    if limit <= 0:
        return 0
    used = int(used_bytes or 0)
    for level in ALERT_LEVELS:          # integer math: exactly 80 % counts as 80
        if used * 100 >= level * limit:
            return level
    return 0


def percent_of(used_bytes, limit_mb):
    limit = int(limit_mb or 0) * 1048576
    if limit <= 0:
        return None
    return round(int(used_bytes or 0) * 100.0 / limit, 2)


# ------------------------------------------------------------ helper calls

def status():
    """True when prjquota is enforced on this host; False otherwise/on error."""
    try:
        return bool(call('status').get('active'))
    except Exception:  # noqa: BLE001 - an unreachable helper means "not active"
        return False


def assign(project, paths):
    if not valid_project(project):
        raise ValueError('invalid quota project')
    paths, merged = list(paths), {'status': 'ok', 'tagged': [], 'skipped': [], 'warnings': 0}
    # The helper refuses more than 64 paths (three per site) in one call.
    for start in range(0, len(paths), ASSIGN_BATCH):
        data = call('assign', {'project': project, 'paths': paths[start:start + ASSIGN_BATCH]})
        if data.get('status') == 'inactive':
            return data
        for key in ('tagged', 'skipped', 'warnings'):
            merged[key] += data.get(key) or type(merged[key])()
    return merged


def limit(project, hard_mb, inodes):
    if not valid_project(project):
        raise ValueError('invalid quota project')
    return call('limit', {'project': project, 'hard_mb': int(hard_mb),
                          'inodes': int(inodes)})


def clear(project):
    if not valid_project(project):
        raise ValueError('invalid quota project')
    return call('clear', {'project': project})


_cache = {'at': 0.0, 'data': None}
_cache_lock = threading.Lock()


def _normalize_report(data):
    projects = {}
    for key, value in (data.get('projects') or {}).items():
        try:
            project = int(key)
        except (TypeError, ValueError):
            continue
        if not isinstance(value, dict):
            continue
        projects[project] = {name: int(value.get(name) or 0) for name in
                             ('used_bytes', 'hard_bytes', 'files', 'inode_hard')}
    return {'active': bool(data.get('active')), 'projects': projects}


def get_report(force=False, ttl=REPORT_TTL):
    """Cached ``report`` result ``{'active', 'projects': {id: {...}}}``; ``None``
    when the helper is unavailable, failing or reports quota inactive."""
    now = time.monotonic()
    with _cache_lock:
        if not force and _cache['data'] is not None and now - _cache['at'] < ttl:
            return _cache['data']
    try:
        data = call('report')
    except Exception:  # noqa: BLE001
        log.warning('quota report failed', exc_info=True)
        data = None
    report = None
    if isinstance(data, dict) and data.get('status') == 'ok' and data.get('active'):
        report = _normalize_report(data)
    with _cache_lock:
        _cache['at'] = now
        _cache['data'] = report
    return report


def reset_cache():
    with _cache_lock:
        _cache['at'] = 0.0
        _cache['data'] = None


# ------------------------------------------------------------- DB functions

def _audit(db, subscription_id, event, detail, actor_id=None):
    db.execute(
        'INSERT INTO subscription_events(subscription_id,actor_id,event,detail)'
        ' VALUES(%s,%s,%s,%s)',
        (subscription_id, actor_id, event, json.dumps(detail)))


def ensure_project(db, subscription_id):
    """Project id of a subscription, allocating one from the sequence if the row
    has none (rows created before migration 050 or restored by hand)."""
    row = db.execute('SELECT quota_project FROM subscriptions WHERE id=%s',
                     (str(subscription_id),)).fetchone()
    if not row:
        return None
    if row['quota_project']:
        return int(row['quota_project'])
    row = db.execute(
        "UPDATE subscriptions SET quota_project=nextval('subscription_quota_project_seq')"
        ' WHERE id=%s AND quota_project IS NULL RETURNING quota_project',
        (str(subscription_id),)).fetchone()
    if row:
        return int(row['quota_project'])
    row = db.execute('SELECT quota_project FROM subscriptions WHERE id=%s',
                     (str(subscription_id),)).fetchone()
    return int(row['quota_project']) if row and row['quota_project'] else None


def subscription_paths(db, subscription_id):
    paths = []
    for row in db.execute('SELECT id FROM sites WHERE subscription_id=%s ORDER BY created_at',
                          (str(subscription_id),)).fetchall():
        paths.extend(site_paths(row['id']))
    return paths


def measured_disk_bytes(db, subscription_id):
    """Fallback usage when quota is inactive: the old measured sums."""
    row = db.execute(
        'SELECT coalesce(sum(coalesce(sd.total_bytes,st.bytes,0)),0)::bigint AS bytes'
        ' FROM sites s LEFT JOIN site_disk sd ON sd.site_id=s.id'
        ' LEFT JOIN site_storage st ON st.site_id=s.id WHERE s.subscription_id=%s',
        (str(subscription_id),)).fetchone()
    return int(row['bytes'])


def disk_usage(db, subscription_id, report=None, ttl=REPORT_TTL):
    """``(used_bytes, source)``; source ``quota`` = whole site trees from the
    kernel accounting, ``measured`` = the old per-site measurement sum."""
    row = db.execute(
        'SELECT quota_project,quota_applied_at,quota_error FROM subscriptions WHERE id=%s',
        (str(subscription_id),)).fetchone()
    report = report if report is not None else get_report(ttl=ttl)
    if (report and report['active'] and row and row['quota_project']
            and row['quota_applied_at'] and not row['quota_error']):
        entry = report['projects'].get(int(row['quota_project']))
        return (int(entry['used_bytes']) if entry else 0), 'quota'
    return measured_disk_bytes(db, subscription_id), 'measured'


def pool_state(db, subscription_id, ttl=REPORT_TTL):
    """Everything a screen needs about one subscription's disk pool."""
    row = db.execute(
        'SELECT id,limits,quota_project,quota_applied_at,quota_error,status,addon_limits'
        ' FROM subscriptions WHERE id=%s', (str(subscription_id),)).fetchone()
    if not row:
        return None
    limit_mb = disk_limit_mb(row)  # effective: plan + override + add-ons
    used, source = disk_usage(db, subscription_id, ttl=ttl)
    return {
        'subscription_id': str(row['id']),
        'project': row['quota_project'],
        'active': source == 'quota',
        'source': source,
        'used_bytes': used,
        'limit_mb': limit_mb,
        'limit_bytes': limit_mb * 1048576,
        'hard_bytes': hard_limit_mb(limit_mb) * 1048576,
        'unlimited': limit_mb <= 0,
        'percent': percent_of(used, limit_mb),
        'level': level_for(used, limit_mb),
        'applied_at': row['quota_applied_at'].isoformat() if row['quota_applied_at'] else None,
        'error': row['quota_error'],
    }


def apply_subscription(connect, subscription_id, actor_id=None, reason='apply', retag=True):
    """Tag every site tree of the subscription and set its limit. Never raises:
    a failure is stored in ``quota_error`` and audited so ``reconcile`` retries.
    ``retag=False`` (plan change) only moves the limit, unless the subscription
    was never applied successfully. Returns ``{'status': 'ok'|'inactive'|'failed'|'skipped', ...}``."""
    subscription_id = str(subscription_id)
    with connect() as db:
        row = db.execute(
            'SELECT id,limits,status,quota_applied_at,quota_error,addon_limits FROM subscriptions'
            ' WHERE id=%s', (subscription_id,)).fetchone()
        if not row or row['status'] == 'deleted':
            return {'status': 'skipped'}
        project = ensure_project(db, subscription_id)
        retag = retag or not row['quota_applied_at'] or bool(row['quota_error'])
        paths = subscription_paths(db, subscription_id) if retag else []
        max_mb = disk_limit_mb(row)  # effective (limits_core)
    if not project:
        return {'status': 'skipped'}
    try:
        tagged = assign(project, paths) if paths else {'status': 'ok'}
        limited = limit(project, hard_limit_mb(max_mb), inode_limit(max_mb))
    except Exception as error:  # noqa: BLE001 - provisioning must never fail on quota
        message = str(error)[:300]
        log.warning('quota apply failed for %s: %s', subscription_id, message)
        try:
            with connect() as db:
                db.execute('UPDATE subscriptions SET quota_error=%s WHERE id=%s',
                           (message, subscription_id))
                _audit(db, subscription_id, 'quota.apply-failed',
                       {'reason': reason, 'project': project, 'error': message}, actor_id)
        except Exception:  # noqa: BLE001
            log.warning('quota failure could not be recorded', exc_info=True)
        return {'status': 'failed', 'project': project, 'error': message}
    if 'inactive' in (tagged.get('status'), limited.get('status')):
        with connect() as db:
            db.execute('UPDATE subscriptions SET quota_applied_at=NULL,quota_error=NULL'
                       ' WHERE id=%s', (subscription_id,))
        return {'status': 'inactive', 'project': project}
    with connect() as db:
        db.execute('UPDATE subscriptions SET quota_applied_at=now(),quota_error=NULL'
                   ' WHERE id=%s', (subscription_id,))
        _audit(db, subscription_id, 'quota.apply',
               {'reason': reason, 'project': project, 'paths': len(paths),
                'hard_mb': hard_limit_mb(max_mb)}, actor_id)
    reset_cache()
    return {'status': 'ok', 'project': project, 'paths': len(paths),
            'hard_mb': hard_limit_mb(max_mb)}


def apply_site(connect, site_id, reason='site-ready'):
    """After a site becomes ready (or a release lands): apply its subscription.
    Sites without a subscription stay untagged."""
    try:
        with connect() as db:
            row = db.execute('SELECT subscription_id FROM sites WHERE id=%s',
                             (str(site_id),)).fetchone()
        if not row or not row['subscription_id']:
            return {'status': 'skipped'}
        return apply_subscription(connect, str(row['subscription_id']), reason=reason)
    except Exception:  # noqa: BLE001
        log.warning('quota apply_site failed', exc_info=True)
        return {'status': 'failed'}


def clear_subscription(connect, subscription_id, actor_id=None):
    """Remove the limit of a deleted subscription. Never raises."""
    subscription_id = str(subscription_id)
    try:
        with connect() as db:
            row = db.execute('SELECT quota_project FROM subscriptions WHERE id=%s',
                             (subscription_id,)).fetchone()
        if not row or not row['quota_project']:
            return {'status': 'skipped'}
        result = clear(int(row['quota_project']))
        with connect() as db:
            db.execute('UPDATE subscriptions SET quota_applied_at=NULL,quota_error=NULL,'
                       'quota_used_bytes=NULL WHERE id=%s', (subscription_id,))
            _audit(db, subscription_id, 'quota.clear',
                   {'project': int(row['quota_project'])}, actor_id)
        reset_cache()
        return {'status': result.get('status', 'ok')}
    except Exception as error:  # noqa: BLE001
        log.warning('quota clear failed for %s', subscription_id, exc_info=True)
        return {'status': 'failed', 'error': str(error)[:200]}


def reconcile(connect, only_failed=False, actor_id=None):
    """Re-apply assign + limit for every live subscription, then refresh usage
    and alerts. ``only_failed`` retries just the ones never applied or failed."""
    with connect() as db:
        where = "status <> 'deleted'"
        if only_failed:
            where += ' AND (quota_applied_at IS NULL OR quota_error IS NOT NULL)'
        ids = [str(row['id']) for row in db.execute(
            'SELECT id FROM subscriptions WHERE ' + where + ' ORDER BY created_at').fetchall()]
    summary = {'subscriptions': len(ids), 'ok': 0, 'inactive': 0, 'failed': 0,
               'skipped': 0, 'errors': []}
    active = status()
    if not active:
        # Nothing can be enforced; still mark the host state, skip per-site work.
        summary['active'] = False
        summary['inactive'] = len(ids)
        return summary
    for subscription_id in ids:
        result = apply_subscription(connect, subscription_id, actor_id=actor_id,
                                    reason='reconcile')
        summary[result['status']] = summary.get(result['status'], 0) + 1
        if result['status'] == 'failed':
            summary['errors'].append({'subscription_id': subscription_id,
                                      'error': result.get('error', '')[:120]})
    summary['active'] = True
    summary.update(measure(connect))
    return summary


def measure(connect):
    """Store usage from one report and evaluate the 80/90/100 % alerts."""
    report = get_report(force=True)
    if not report:
        return {'measured': 0, 'alerts': 0}
    measured = alerts = 0
    with connect() as db:
        rows = db.execute(
            'SELECT s.id,s.limits,s.quota_project,s.quota_applied_at,s.quota_error,'
            ' d.hostname AS hostname,s.addon_limits'
            ' FROM subscriptions s LEFT JOIN domains d ON d.id=s.primary_domain_id'
            " WHERE s.status <> 'deleted' AND s.quota_project IS NOT NULL").fetchall()
        for row in rows:
            if not row['quota_applied_at'] or row['quota_error']:
                continue
            entry = report['projects'].get(int(row['quota_project']))
            used = int(entry['used_bytes']) if entry else 0
            max_mb = disk_limit_mb(row)  # effective (limits_core)
            try:
                with db.transaction():  # savepoint: one bad row must not abort the rest
                    # usage.disk_bytes is what the list screens read; keep it exact.
                    db.execute("UPDATE subscriptions SET quota_used_bytes=%s,"
                               "quota_measured_at=now(),usage=usage||jsonb_build_object("
                               "'disk_bytes',%s::bigint,'disk_source','quota',"
                               "'approximate',false) WHERE id=%s",
                               (used, used, str(row['id'])))
                    if evaluate_alert(db, str(row['id']), str(row['hostname'] or ''),
                                      used, max_mb):
                        alerts += 1
                measured += 1
            except Exception:  # noqa: BLE001
                log.warning('quota measure failed for %s', row['id'], exc_info=True)
    return {'measured': measured, 'alerts': alerts}


def alert_fingerprint(subscription_id, rule=ALERT_RULE):
    return hashlib.sha256((rule + ':' + str(subscription_id)).encode()).hexdigest()[:16]


def _alert_site(db, subscription_id):
    row = db.execute(
        'SELECT d.site_id AS site_id FROM subscriptions s'
        ' JOIN domains d ON d.id=s.primary_domain_id WHERE s.id=%s',
        (subscription_id,)).fetchone()
    if row and row['site_id']:
        return row['site_id']
    row = db.execute('SELECT id FROM sites WHERE subscription_id=%s ORDER BY created_at LIMIT 1',
                     (subscription_id,)).fetchone()
    return row['id'] if row else None


def evaluate_alert(db, subscription_id, hostname, used_bytes, max_disk_mb,
                   rule=ALERT_RULE, label='Disk kotası'):
    """Open/escalate/resolve the panel alert of one subscription. E-mail stays
    off: this only writes the ``alerts`` row. Returns True when a row is open.
    ``rule``/``label`` let the database and mail size limits (resource_quota)
    reuse the same 80/90/100 % lifecycle with their own fingerprint."""
    level = level_for(used_bytes, max_disk_mb)
    fingerprint = alert_fingerprint(subscription_id, rule)
    existing = db.execute(
        "SELECT id,detail FROM alerts WHERE fingerprint=%s AND status<>'resolved'"
        ' ORDER BY opened_at DESC LIMIT 1', (fingerprint,)).fetchone()
    if level == 0:
        if existing:
            db.execute("UPDATE alerts SET status='resolved',resolved_at=now(),last_seen=now()"
                       ' WHERE id=%s', (existing['id'],))
        return False
    used_mb = int(used_bytes) // 1048576
    summary = ('%s %%%d doldu: %s (%d / %d MB)'
               % (label, level, hostname or subscription_id[:8], used_mb, int(max_disk_mb)))[:300]
    severity = 'critical' if level >= 100 else 'warning'
    percent = percent_of(used_bytes, max_disk_mb)
    detail = json.dumps({'subscription_id': subscription_id, 'level': level,
                         'used_bytes': int(used_bytes), 'limit_mb': int(max_disk_mb)})
    if not existing:
        site_id = _alert_site(db, subscription_id)
        db.execute(
            'INSERT INTO alerts(fingerprint,rule,severity,scope,site_id,summary,detail,'
            'value,threshold) VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s)',
            (fingerprint, rule, severity, 'site' if site_id else 'global', site_id,
             summary, detail, percent, level))
        return True
    try:
        previous = int((existing['detail'] or {}).get('level') or 0)
    except (TypeError, ValueError, AttributeError):
        previous = 0
    if level > previous:
        # Escalation re-opens an acknowledged alert: the situation got worse.
        db.execute(
            "UPDATE alerts SET status='open',acked_at=NULL,acked_by=NULL,severity=%s,"
            'summary=%s,detail=%s::jsonb,value=%s,threshold=%s,last_seen=now(),'
            'repeat_count=repeat_count+1 WHERE id=%s',
            (severity, summary, detail, percent, level, existing['id']))
    else:
        db.execute(
            'UPDATE alerts SET severity=%s,summary=%s,detail=%s::jsonb,value=%s,'
            'threshold=%s,last_seen=now() WHERE id=%s',
            (severity, summary, detail, percent, level, existing['id']))
    return True
