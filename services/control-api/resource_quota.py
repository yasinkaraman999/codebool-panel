"""Separate size limits for databases and mail (docs/service-plans.md §9).

Two optional plan limit keys, same semantics as ``max_traffic_gb``: absent or
0 = unlimited (every plan made before 2026-12-16 stays unlimited).

* ``max_db_mb``: total data_length+index_length of every registered MariaDB
  database of the subscription's sites. Measured every 5 minutes through the
  root helper (``cloudpanel-db-helper sizes``, registered names only, system
  schemas never). Over ``max_db_mb * 1.05`` the databases are write-locked
  (``write-lock``: SELECT/DELETE/DROP stay so the owner can clean up); below
  ``max_db_mb`` the original grants come back (``write-unlock``). Between the
  two the current state is kept (hysteresis). New databases are refused while
  the pool is full.
* ``max_mail_mb``: the sum of mailbox quotas handed out must fit; Dovecot keeps
  enforcing each box. Usage comes from ``doveadm quota get -A`` through the
  existing ``cloudpanel-mail-helper quota-report`` verb.

Both raise the 80/90/100 % alerts (rules ``db_quota`` / ``mail_quota``) with
the same lifecycle as the disk pool (quota.evaluate_alert).
"""
from __future__ import annotations

import json
import logging
import os
import subprocess

from fastapi import HTTPException

import quota
from limits_core import limit_message, row_limits

MB = 1048576
DB_RULE = 'db_quota'
MAIL_RULE = 'mail_quota'
DB_LABEL = 'Veritabanı kotası'
MAIL_LABEL = 'Posta kotası'
DB_HELPER = '/usr/local/sbin/cloudpanel-db-helper'
MAIL_HELPER = '/usr/local/sbin/cloudpanel-mail-helper'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
DB_VERBS = ('sizes', 'write-lock', 'write-unlock')
LOCKABLE = ('ready', 'rotating')
# Quota a new mailbox gets when the caller does not name one (the API default).
DEFAULT_MAILBOX_MB = 1024
log = logging.getLogger(__name__)


class SizeQuotaError(RuntimeError):
    """A helper ran and failed (or answered garbage)."""


def enabled():
    """Off under pytest (tests replace the invokers) and by CONTROL_SIZE_QUOTA=off."""
    if os.environ.get('PYTEST_CURRENT_TEST'):
        return False
    return os.environ.get('CONTROL_SIZE_QUOTA', 'on') != 'off'


# ------------------------------------------------------------------ helpers

def invoke_db_helper(verb, site_id=None, name=None):
    """One exact db-helper verb; ``None`` when switched off or not installed."""
    if verb not in DB_VERBS:
        raise ValueError('unknown db helper verb')
    if not enabled() or not os.path.exists(DB_HELPER):
        return None
    args = ['/usr/bin/sudo', '-n', DB_HELPER, verb]
    if verb != 'sizes':
        args += [str(site_id), str(name)]
    try:
        result = subprocess.run(args, input=b'', capture_output=True, timeout=180,
                                check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        raise SizeQuotaError('db helper could not be started') from None
    try:
        data = json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        data = {}
    if result.returncode or not isinstance(data, dict) or data.get('status') != 'ok':
        raise SizeQuotaError('db helper %s failed' % verb)
    return data


def invoke_mail_helper(action, payload):
    """``quota-report`` of the mail helper; ``None`` when off or not installed."""
    if not enabled() or not os.path.exists(MAIL_HELPER):
        return None
    import mail_hosting_api
    try:
        return mail_hosting_api.invoke_helper(action, payload, timeout=150)
    except RuntimeError as error:
        raise SizeQuotaError(str(error)) from None


def limit_mb(limits, key):
    """Optional size limit in MB; 0 = unlimited (absent, null, bad value)."""
    value = (limits or {}).get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def lock_target(used_bytes, max_mb, locked):
    """Should the subscription's databases be write-locked? Lock above the hard
    limit (plan * 1.05), unlock below the plan value, keep state in between."""
    if max_mb <= 0:
        return False
    used = int(used_bytes or 0)
    if used > quota.hard_limit_mb(max_mb) * MB:
        return True
    if used < max_mb * MB:
        return False
    return bool(locked)


def group_db_sizes(databases, site_subscriptions):
    """``{subscription_id: bytes}`` from helper rows ``{site_id, name, bytes}``.
    Databases of sites without a subscription are ignored."""
    totals = {}
    for item in databases or []:
        if not isinstance(item, dict):
            continue
        sub = site_subscriptions.get(str(item.get('site_id')))
        if not sub:
            continue
        try:
            size = max(0, int(item.get('bytes') or 0))
        except (TypeError, ValueError):
            continue
        totals[sub] = totals.get(sub, 0) + size
    return totals


def group_mail_usage(mailboxes, domain_subscriptions):
    """``{subscription_id: bytes}`` from quota-report rows ``{email, used_mb}``."""
    totals = {}
    for item in mailboxes or []:
        if not isinstance(item, dict):
            continue
        email = str(item.get('email') or '').lower()
        domain = str(item.get('domain') or email.rpartition('@')[2]).lower()
        sub = domain_subscriptions.get(domain)
        used = item.get('used_mb')
        if not sub or isinstance(used, bool) or not isinstance(used, (int, float)):
            continue
        totals[sub] = totals.get(sub, 0) + max(0, int(used)) * MB
    return totals


def _event(db, subscription_id, event, detail, actor_id=None):
    db.execute(
        'INSERT INTO subscription_events(subscription_id,actor_id,event,detail)'
        ' VALUES(%s,%s,%s,%s)',
        (str(subscription_id), actor_id, event, json.dumps(detail)))


# -------------------------------------------------------------- measurement

def measure_databases(connect):
    """Store ``db_used_bytes`` for every live subscription. Skipped (previous
    values kept) when the helper is unavailable."""
    data = invoke_db_helper('sizes')
    if data is None:
        return {'db_measured': 0, 'db_skipped': True}
    with connect() as db:
        site_subs = {str(row['id']): str(row['subscription_id']) for row in db.execute(
            'SELECT id,subscription_id FROM sites WHERE subscription_id IS NOT NULL').fetchall()}
        totals = group_db_sizes(data.get('databases'), site_subs)
        ids = [str(row['id']) for row in db.execute(
            "SELECT id FROM subscriptions WHERE status<>'deleted'").fetchall()]
        for sub in ids:
            db.execute('UPDATE subscriptions SET db_used_bytes=%s,db_measured_at=now()'
                       ' WHERE id=%s', (int(totals.get(sub, 0)), sub))
    return {'db_measured': len(ids)}


def measure_mail(connect):
    """Store ``mail_used_bytes`` from Dovecot's quota accounting."""
    data = invoke_mail_helper('quota-report', {})
    if data is None or data.get('source') == 'unavailable' \
            or not isinstance(data.get('mailboxes'), list):
        return {'mail_measured': 0, 'mail_skipped': True}
    with connect() as db:
        domain_subs = {}
        for row in db.execute(
                "SELECT lower(hostname::text) AS domain,subscription_id FROM domains"
                " WHERE status<>'deleted' AND subscription_id IS NOT NULL").fetchall():
            domain_subs[row['domain']] = str(row['subscription_id'])
        totals = group_mail_usage(data['mailboxes'], domain_subs)
        ids = [str(row['id']) for row in db.execute(
            "SELECT id FROM subscriptions WHERE status<>'deleted'").fetchall()]
        for sub in ids:
            db.execute('UPDATE subscriptions SET mail_used_bytes=%s,mail_measured_at=now()'
                       ' WHERE id=%s', (int(totals.get(sub, 0)), sub))
    return {'mail_measured': len(ids)}


# -------------------------------------------------------------- enforcement

def subscription_databases(db, subscription_id):
    return db.execute(
        'SELECT d.site_id::text AS site_id,d.name,d.write_locked FROM site_databases d'
        ' JOIN sites s ON s.id=d.site_id WHERE s.subscription_id=%s'
        " AND d.status IN ('ready','rotating') ORDER BY d.created_at",
        (str(subscription_id),)).fetchall()


def enforce_subscription(connect, subscription_id, actor_id=None, reason='cycle'):
    """Bring one subscription's databases to the lock state its usage asks for.

    Idempotent: only databases whose ``write_locked`` differs from the target
    reach the helper; an event is written only when something changed or
    failed. Never touches databases of another subscription."""
    subscription_id = str(subscription_id)
    with connect() as db:
        row = db.execute('SELECT * FROM subscriptions WHERE id=%s',
                         (subscription_id,)).fetchone()
        if not row or row['status'] == 'deleted':
            return {'status': 'skipped'}
        max_mb = limit_mb(row_limits(row), 'max_db_mb')
        target = lock_target(row['db_used_bytes'], max_mb, row['db_write_locked'])
        pending = [item for item in subscription_databases(db, subscription_id)
                   if bool(item['write_locked']) != target]
    if not pending and bool(row['db_write_locked']) == target:
        return {'status': 'ok', 'locked': target, 'changed': 0}
    verb = 'write-lock' if target else 'write-unlock'
    done, failed, inactive = [], [], False
    for item in pending:
        try:
            result = invoke_db_helper(verb, item['site_id'], item['name'])
        except Exception:  # noqa: BLE001 - retried on the next cycle
            log.warning('db %s failed for %s', verb, item['name'], exc_info=True)
            failed.append(item['name'])
            continue
        if result is None:
            inactive = True
            break
        done.append(item['name'])
    if inactive:
        return {'status': 'inactive', 'locked': bool(row['db_write_locked'])}
    with connect() as db:
        db.execute('UPDATE subscriptions SET db_write_locked=%s,'
                   'db_locked_at=CASE WHEN %s THEN coalesce(db_locked_at,now()) ELSE NULL END'
                   ' WHERE id=%s', (target, target, subscription_id))
        _event(db, subscription_id, 'db_quota.lock' if target else 'db_quota.unlock',
               {'reason': reason, 'used_bytes': int(row['db_used_bytes'] or 0),
                'limit_mb': max_mb, 'hard_mb': quota.hard_limit_mb(max_mb),
                'databases': done, 'failed': failed}, actor_id)
    return {'status': 'failed' if failed else 'ok', 'locked': target,
            'changed': len(done), 'failed': failed}


def enforce_databases(connect):
    """Every live subscription that has a limit, a measurement or a lock."""
    with connect() as db:
        ids = [str(row['id']) for row in db.execute(
            "SELECT id FROM subscriptions WHERE status<>'deleted' AND (db_write_locked"
            " OR (db_used_bytes IS NOT NULL AND coalesce((limits->>'max_db_mb')::bigint,0)>0))"
            ' ORDER BY created_at').fetchall()]
    summary = {'db_locked': 0, 'db_failed': 0}
    for sub in ids:
        try:
            result = enforce_subscription(connect, sub)
        except Exception:  # noqa: BLE001
            log.warning('db quota enforce failed for %s', sub, exc_info=True)
            summary['db_failed'] += 1
            continue
        if result.get('locked'):
            summary['db_locked'] += 1
        if result.get('status') == 'failed':
            summary['db_failed'] += 1
    return summary


def evaluate_alerts(connect):
    """80/90/100 % alerts of both size pools for every live subscription."""
    opened = 0
    with connect() as db:
        rows = db.execute(
            'SELECT s.*,d.hostname AS hostname'
            ' FROM subscriptions s LEFT JOIN domains d ON d.id=s.primary_domain_id'
            " WHERE s.status<>'deleted'").fetchall()
        for row in rows:
            limits = row_limits(row)
            for rule, label, key, used in (
                    (DB_RULE, DB_LABEL, 'max_db_mb', row['db_used_bytes']),
                    (MAIL_RULE, MAIL_LABEL, 'max_mail_mb', row['mail_used_bytes'])):
                try:
                    with db.transaction():
                        if quota.evaluate_alert(db, str(row['id']), str(row['hostname'] or ''),
                                                int(used or 0), limit_mb(limits, key),
                                                rule=rule, label=label):
                            opened += 1
                except Exception:  # noqa: BLE001
                    log.warning('size alert failed for %s', row['id'], exc_info=True)
    return {'size_alerts': opened}


def cycle(connect):
    """The 5-minute pass (quota loop): measure, enforce, alert. Never raises."""
    summary = {}
    for step in (measure_databases, enforce_databases, measure_mail, evaluate_alerts):
        try:
            summary.update(step(connect))
        except Exception:  # noqa: BLE001 - one failing step never blocks the rest
            log.warning('size quota step %s failed', step.__name__, exc_info=True)
            summary[step.__name__ + '_error'] = True
    return summary


# -------------------------------------------------------------- admission

def pool_view(used_bytes, max_mb, measured_at=None, **extra):
    used = int(used_bytes or 0)
    out = {'used_bytes': used, 'limit_mb': max_mb, 'limit_bytes': max_mb * MB,
           'unlimited': max_mb <= 0, 'percent': quota.percent_of(used, max_mb),
           'level': quota.level_for(used, max_mb),
           'measured': used_bytes is not None,
           'measured_at': measured_at.isoformat() if measured_at else None}
    out.update(extra)
    return out


def size_pools(db, subscription_id):
    """Database and mail pools of one subscription for the detail screens."""
    row = db.execute('SELECT * FROM subscriptions WHERE id=%s',
                     (str(subscription_id),)).fetchone()
    if not row:
        return None
    limits = row_limits(row)
    db_mb = limit_mb(limits, 'max_db_mb')
    mail_mb = limit_mb(limits, 'max_mail_mb')
    mail = mail_pool(db, subscription_id, limits)
    return {
        'db': pool_view(row['db_used_bytes'], db_mb, row['db_measured_at'],
                        hard_bytes=quota.hard_limit_mb(db_mb) * MB,
                        write_locked=bool(row['db_write_locked'])),
        'mail': pool_view(row['mail_used_bytes'], mail_mb, row['mail_measured_at'],
                          allocated_mb=mail['allocated_mb'],
                          unlimited_boxes=mail['unlimited_boxes'],
                          remaining_mb=mail['remaining_mb']),
    }


def database_size_error(db, subscription_id):
    """None when a new database may be created, else the Turkish refusal."""
    if not subscription_id:
        return None
    row = db.execute('SELECT * FROM subscriptions WHERE id=%s',
                     (str(subscription_id),)).fetchone()
    if not row:
        return None
    max_mb = limit_mb(row_limits(row), 'max_db_mb')
    if max_mb <= 0:
        return None
    used = int(row['db_used_bytes'] or 0)
    if row['db_write_locked'] or used >= max_mb * MB:
        return ('Veritabanı alanı doldu: aboneliğin veritabanları %d / %d MB kullanıyor. '
                'Yeni veritabanı açılamaz; gereksiz tabloları silin veya planı yükseltin.'
                % (used // MB, max_mb))
    return None


def new_database_error(db, subscription_id):
    """Plan database count, then the size pool: the checks of
    POST /sites/{id}/databases for installers that create a database."""
    from db_api import COUNTED
    from subscription_api import database_quota_error
    if not subscription_id:
        return None
    sub = db.execute('SELECT limits,addon_limits FROM subscriptions WHERE id=%s',
                     (str(subscription_id),)).fetchone()
    if not sub:
        return None
    used = db.execute('SELECT count(*) AS n FROM site_databases d JOIN sites s ON s.id=d.site_id'
                      ' WHERE s.subscription_id=%s AND d.status IN ' + COUNTED,
                      (str(subscription_id),)).fetchone()['n']
    return database_quota_error(row_limits(sub), used) or database_size_error(db, subscription_id)


def admit_new_site(db, subscription_id, *, runtime, ram_mb, cpu_millis, kind=None, database=False):
    """Everything the normal domain route checks before one more site, for the
    installers that insert the rows themselves (WordPress staging):
    plan sites/domains/kind slots, disk, app and database counts and the
    reseller's quota. Raises HTTPException. Call under ``serialize(db)`` in the
    inserting transaction. Returns the domain kind (None: decided here)."""
    from subscription_api import (APP_RUNTIMES, _usage, domain_kind_checks,
                                  enforce_count_limit, limit_int)
    sub = db.execute('SELECT sub.*,u.reseller_id AS owner_reseller FROM subscriptions sub'
                     ' LEFT JOIN users u ON u.id=sub.owner_user_id WHERE sub.id=%s',
                     (str(subscription_id),)).fetchone()
    if not sub or sub['status'] != 'active':
        raise HTTPException(409, 'Subscription is not active')
    if kind is None:
        kind = 'addon' if db.execute(
            "SELECT 1 FROM domains WHERE subscription_id=%s AND kind='primary'"
            " AND status<>'deleted' LIMIT 1", (str(subscription_id),)).fetchone() else 'primary'
    limits, usage = row_limits(sub), _usage(db, str(subscription_id))
    checks = domain_kind_checks(usage, kind) if kind != 'primary' else (
        ('max_sites', 'sites', usage['sites']), ('max_domains', 'domains', usage['domains']))
    for key, _resource, current in checks:
        if current + 1 > limit_int(limits, key):
            raise HTTPException(422, limit_message(key, current, limit_int(limits, key)))
    disk_limit = limit_int(limits, 'max_disk_mb') * MB
    if disk_limit and usage['disk_bytes'] > disk_limit:
        raise HTTPException(422, 'Plan disk sınırı dolu; yer açın ya da planı yükseltin')
    if runtime in APP_RUNTIMES:
        enforce_count_limit(db, subscription_id, 'apps')
    message = new_database_error(db, subscription_id) if database else None
    if message:
        raise HTTPException(409, message)
    _reseller_room(db, sub['owner_reseller'], ram_mb, cpu_millis)
    return kind


def _reseller_room(db, reseller_id, ram_mb, cpu_millis):
    """The rule of app.check_limits with one more site of this size."""
    if reseller_id is None:
        return
    limits = db.execute('SELECT * FROM reseller_quotas WHERE reseller_id=%s', (reseller_id,)).fetchone()
    used = db.execute(
        'SELECT count(*)::int AS sites,coalesce(sum(s.ram_mb),0)::int AS ram,'
        ' coalesce(sum(s.cpu_millis),0)::int AS cpu FROM sites s JOIN users u ON u.id=s.owner_id'
        ' WHERE u.reseller_id=%s', (reseller_id,)).fetchone()
    if not limits or used['sites'] + 1 > limits['max_sites'] \
            or used['ram'] + ram_mb > limits['ram_mb'] or used['cpu'] + cpu_millis > limits['cpu_millis']:
        raise HTTPException(409, 'Reseller quota exceeded')


def import_size_error(db, subscription_id):
    """A dump import into a full/locked pool is refused the same way."""
    message = database_size_error(db, subscription_id)
    if message:
        return message.replace('Yeni veritabanı açılamaz', 'İçe aktarma yapılamaz')
    return None


def mail_pool(db, subscription_id, limits, exclude_id=None):
    """Allocation of the subscription's mailbox quotas. Boxes with quota 0
    (unlimited, from before the limit) are counted separately, not in MB."""
    rows = db.execute(
        'SELECT mb.id,mb.quota_mb FROM mailboxes mb JOIN mail_domains md ON md.id=mb.domain_id'
        ' WHERE md.domain IN (SELECT hostname::text FROM domains'
        " WHERE subscription_id=%s AND status<>'deleted')",
        (str(subscription_id),)).fetchall()
    allocated = unlimited = 0
    for row in rows:
        if exclude_id is not None and row['id'] == exclude_id:
            continue
        value = int(row['quota_mb'] or 0)
        if value > 0:
            allocated += value
        else:
            unlimited += 1
    maximum = limit_mb(limits, 'max_mail_mb')
    return {'limit_mb': maximum, 'allocated_mb': allocated, 'unlimited_boxes': unlimited,
            'remaining_mb': max(0, maximum - allocated) if maximum else None}


def mailbox_quota(db, subscription_id, limits, quota_mb, explicit=True,
                  mailbox_id=None, current=None):
    """Admit a mailbox quota against ``max_mail_mb``; returns the quota to store.

    * no limit -> unchanged;
    * new box without an explicit quota -> min(1024, remaining);
    * 0 (unlimited) is refused while the subscription has a mail limit;
    * lowering an existing box (or bounding an unlimited one) is always fine;
    * anything that would push the allocation past the limit -> 409."""
    if not subscription_id or limit_mb(limits, 'max_mail_mb') <= 0:
        return quota_mb
    if mailbox_id is not None and current is not None and quota_mb == current:
        return quota_mb
    pool = mail_pool(db, subscription_id, limits, exclude_id=mailbox_id)
    maximum, remaining = pool['limit_mb'], pool['remaining_mb']
    if mailbox_id is None and not explicit:
        quota_mb = min(DEFAULT_MAILBOX_MB, remaining)
        if quota_mb < 1:
            raise HTTPException(409, 'Posta alanı doldu: aboneliğin posta toplamı %d MB ve '
                                     'tamamı posta kutularına ayrılmış. Bir kutunun kotasını '
                                     'düşürün veya planı yükseltin.' % maximum)
        return quota_mb
    if quota_mb == 0:
        raise HTTPException(409, 'Aboneliğin posta toplamı %d MB ile sınırlı; posta kutusuna '
                                 'sınırsız kota verilemez. Kotayı MB olarak girin (en fazla %d MB).'
                                 % (maximum, remaining))
    if mailbox_id is not None and current is not None and (current == 0 or quota_mb <= current):
        return quota_mb
    if quota_mb > remaining:
        raise HTTPException(409, 'Posta alanı yetersiz: bu kutuya en fazla %d MB verilebilir '
                                 '(abonelik posta toplamı %d MB, diğer kutulara ayrılan %d MB).'
                                 % (remaining, maximum, pool['allocated_mb']))
    return quota_mb


def subscription_for_mail_domain(db, hostname):
    """``(subscription_id, limits)`` owning a mail domain, or ``(None, None)``."""
    row = db.execute(
        'SELECT s.* FROM domains d JOIN subscriptions s ON s.id=d.subscription_id'
        " WHERE lower(d.hostname::text)=lower(%s) AND d.status<>'deleted'"
        " AND s.status<>'deleted' LIMIT 1", (str(hostname),)).fetchone()
    return (str(row['id']), row_limits(row)) if row else (None, None)
