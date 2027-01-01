"""Plesk-style customer pages: list, detail card, contact edit, full delete.

A customer is a ``users`` row with role ``customer``. Contact fields are
optional (migration 037). Deleting a customer removes every subscription it
owns (sites, databases, mail, DNS: see subscription_api.destroy_subscription)
and then soft-deletes the user row: disabled, renamed so the username is free,
hidden from lists. The row itself stays because jobs/releases/audit reference
users without ON DELETE.
"""
import re

from fastapi import Depends, HTTPException, Query, Request
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

import quota
from limits_core import disk_limit_mb, row_limits
from auth_2fa import safe_record

EMAIL_RE = re.compile(r'\A[^@\s<>"\']{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,63}\Z')
PHONE_RE = re.compile(r'\A[0-9 +()./-]{3,40}\Z')
CONTACT_FIELDS = ('contact_name', 'company', 'email', 'phone', 'note')
EMAIL_TAKEN = 'Bu e-posta adresi başka bir hesapta kullanılıyor.'


class CustomerUpdate(BaseModel):
    model_config = ConfigDict(extra='forbid')
    contact_name: str | None = Field(default=None, max_length=120)
    company: str | None = Field(default=None, max_length=120)
    email: str | None = Field(default=None, max_length=254)
    phone: str | None = Field(default=None, max_length=40)
    note: str | None = Field(default=None, max_length=1000)
    enabled: bool | None = None


def _iso(value):
    return value.isoformat() if value is not None and hasattr(value, 'isoformat') else value


def _clean(field, value):
    """Normalize one contact field; empty string clears it."""
    if value is None:
        return None
    value = str(value).strip()
    if any(ch in value for ch in '\x00\r') or (field != 'note' and '\n' in value):
        raise HTTPException(422, 'Geçersiz karakter')
    if not value:
        return ''
    if field == 'email':
        value = value.lower()
        if not EMAIL_RE.match(value):
            raise HTTPException(422, 'Geçersiz e-posta adresi')
    if field == 'phone' and not PHONE_RE.match(value):
        raise HTTPException(422, 'Geçersiz telefon numarası')
    return value


def customer_out(row):
    return {
        'id': row['id'],
        'username': row['username'],
        'enabled': row['enabled'],
        'reseller_id': row['reseller_id'],
        'reseller_username': row.get('reseller_username'),
        'contact_name': row.get('contact_name'),
        'company': row.get('company'),
        'email': row.get('email'),
        'phone': row.get('phone'),
        'note': row.get('note'),
        'created_at': _iso(row.get('created_at')),
        'subscriptions': int(row.get('subscription_count') or 0),
        'domains': int(row.get('domain_count') or 0),
        'primary_hostnames': list(row.get('primary_hostnames') or []),
        'disk_used_bytes': int(row.get('disk_used_bytes') or 0),
        'disk_limit_mb': int(row.get('disk_limit_mb') or 0),
        'disk_unlimited': bool(row.get('disk_unlimited')),
    }


DISK_SQL = (
    "SELECT s.owner_user_id,s.limits,s.addon_limits,s.quota_project,s.quota_applied_at,s.quota_error,"
    " (SELECT coalesce(sum(coalesce(sd.total_bytes,st.bytes,0)),0)::bigint FROM sites si"
    "   LEFT JOIN site_disk sd ON sd.site_id=si.id LEFT JOIN site_storage st ON st.site_id=si.id"
    "   WHERE si.subscription_id=s.id) AS measured_bytes"
    " FROM subscriptions s WHERE s.owner_user_id = ANY(%s) AND s.status<>'deleted'")


def disk_totals(db, owner_ids):
    """``{owner_id: (used_bytes, limit_mb, unlimited)}`` summed over each owner's
    live subscriptions in one query; the quota report is read once. A
    subscription with max_disk_mb 0 is unlimited and makes the total unlimited."""
    if not owner_ids:
        return {}
    report = quota.get_report()
    out = {}
    for sub in db.execute(DISK_SQL, (list(owner_ids),)).fetchall():
        entry = None
        if (report and report['active'] and sub['quota_project']
                and sub['quota_applied_at'] and not sub['quota_error']):
            entry = report['projects'].get(int(sub['quota_project'])) or {'used_bytes': 0}
        used = int(entry['used_bytes']) if entry else int(sub['measured_bytes'] or 0)
        try:
            limit = disk_limit_mb(sub)  # effective (limits_core)
        except (TypeError, ValueError):
            limit = 0
        total = out.setdefault(sub['owner_user_id'], [0, 0, False])
        total[0] += used
        total[1] += limit
        total[2] = total[2] or limit == 0
    return {k: tuple(v) for k, v in out.items()}


LIST_SQL = (
    "SELECT u.*,r.username AS reseller_username,"
    " (SELECT count(*) FROM subscriptions s WHERE s.owner_user_id=u.id"
    "   AND s.status<>'deleted') AS subscription_count,"
    " (SELECT count(*) FROM domains d JOIN subscriptions s ON s.id=d.subscription_id"
    "   WHERE s.owner_user_id=u.id AND s.status<>'deleted' AND d.status<>'deleted') AS domain_count,"
    " ARRAY(SELECT d.hostname::text FROM subscriptions s JOIN domains d ON d.id=s.primary_domain_id"
    "   WHERE s.owner_user_id=u.id AND s.status<>'deleted' ORDER BY s.created_at LIMIT 5)"
    "   AS primary_hostnames"
    " FROM users u LEFT JOIN users r ON r.id=u.reseller_id"
    " WHERE u.role='customer' AND u.deleted_at IS NULL")


def install_customers(app, connect, authenticate, superadmin):

    def scope(user):
        if user.get('legacy') or user['role'] == 'superadmin':
            return '', ()
        if user['role'] == 'reseller':
            return ' AND u.reseller_id=%s', (user['id'],)
        raise HTTPException(403, 'Müşteri yönetimi bu hesapta kapalı')

    def load(db, user, customer_id):
        extra, params = scope(user)
        row = db.execute(LIST_SQL + ' AND u.id=%s' + extra,
                         (customer_id, *params)).fetchone()
        if not row:
            raise HTTPException(404, 'Customer not found')
        return row

    @app.get('/customers')
    def list_customers(q: str | None = Query(default=None, max_length=120),
                       status: str | None = Query(default=None, max_length=16),
                       user=Depends(authenticate)):
        extra, params = scope(user)
        values = list(params)
        if status == 'active':
            extra += ' AND u.enabled'
        elif status == 'disabled':
            extra += ' AND NOT u.enabled'
        elif status:
            raise HTTPException(422, 'Unknown status')
        if q:
            needle = '%' + q.strip().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
            extra += (" AND (u.username ILIKE %s OR u.contact_name ILIKE %s OR u.company ILIKE %s"
                      " OR u.email ILIKE %s OR EXISTS (SELECT 1 FROM subscriptions s"
                      " JOIN domains d ON d.subscription_id=s.id WHERE s.owner_user_id=u.id"
                      " AND s.status<>'deleted' AND d.status<>'deleted' AND d.hostname::text ILIKE %s))")
            values.extend([needle] * 5)
        with connect() as db:
            rows = db.execute(LIST_SQL + extra + ' ORDER BY u.username LIMIT 1000',
                              values).fetchall()
            totals = disk_totals(db, [r['id'] for r in rows])
        out = []
        for row in rows:
            used, limit, unlimited = totals.get(row['id'], (0, 0, False))
            out.append(customer_out({**row, 'disk_used_bytes': used,
                                     'disk_limit_mb': limit, 'disk_unlimited': unlimited}))
        return {'customers': out}

    @app.get('/customers/{customer_id}')
    def get_customer(customer_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, customer_id)
            subs = db.execute(
                "SELECT s.id,s.status,s.plan_key,s.hosting_kind,s.created_at,s.limits,s.addon_limits,s.usage,"
                " p.name AS plan_name,d.hostname AS primary_hostname"
                " FROM subscriptions s LEFT JOIN service_plans p ON p.key=s.plan_key"
                " LEFT JOIN domains d ON d.id=s.primary_domain_id"
                " WHERE s.owner_user_id=%s AND s.status<>'deleted' ORDER BY s.created_at",
                (customer_id,)).fetchall()
            domains = db.execute(
                "SELECT d.id,d.hostname,d.kind,d.status,d.created_at,d.subscription_id,d.site_id,"
                " d.mail_enabled,si.kind AS runtime,coalesce(sk.total_bytes,st.bytes) AS disk_bytes"
                " FROM domains d JOIN subscriptions s ON s.id=d.subscription_id"
                " LEFT JOIN sites si ON si.id=d.site_id"
                " LEFT JOIN site_storage st ON st.site_id=d.site_id"
                " LEFT JOIN site_disk sk ON sk.site_id=d.site_id"
                " WHERE s.owner_user_id=%s AND s.status<>'deleted' AND d.status<>'deleted'"
                " ORDER BY CASE d.kind WHEN 'primary' THEN 0 ELSE 1 END,d.hostname",
                (customer_id,)).fetchall()
        out = customer_out(row)
        out['subscription_list'] = [{
            'id': str(s['id']), 'status': s['status'], 'plan_key': s['plan_key'],
            'plan_name': s['plan_name'], 'hosting_kind': s['hosting_kind'],
            'primary_hostname': str(s['primary_hostname']) if s['primary_hostname'] else None,
            'created_at': _iso(s['created_at']), 'limits': row_limits(s), 'usage': s['usage'],
        } for s in subs]
        out['domain_list'] = [{
            'id': str(d['id']), 'hostname': str(d['hostname']), 'kind': d['kind'],
            'status': d['status'], 'created_at': _iso(d['created_at']),
            'subscription_id': str(d['subscription_id']),
            'site_id': str(d['site_id']) if d['site_id'] else None,
            'runtime': d['runtime'], 'mail_enabled': bool(d['mail_enabled']),
            'disk_bytes': int(d['disk_bytes']) if d['disk_bytes'] is not None else None,
        } for d in domains]
        return out

    @app.patch('/customers/{customer_id}')
    def update_customer(customer_id: str, body: CustomerUpdate, request: Request,
                        user=Depends(authenticate)):
        if user.get('legacy'):
            raise HTTPException(403, 'A user session is required')
        sent = body.model_dump(exclude_unset=True)
        changes = {}
        for field in CONTACT_FIELDS:
            if field in sent:
                value = _clean(field, sent[field])
                changes[field] = value or None
        with connect() as db:
            load(db, user, customer_id)
            if changes.get('email') and db.execute(
                    'SELECT 1 FROM users WHERE lower(email)=lower(%s) AND id<>%s',
                    (changes['email'], customer_id)).fetchone():
                # Generic on purpose: never reveal which account holds it.
                raise HTTPException(409, EMAIL_TAKEN)
            for field, value in changes.items():
                try:
                    db.execute('UPDATE users SET ' + field + '=%s WHERE id=%s',
                               (value, customer_id))
                except UniqueViolation:  # lost a race on users_email_unique
                    raise HTTPException(409, EMAIL_TAKEN) from None
            if sent.get('enabled') is not None:
                db.execute('UPDATE users SET enabled=%s WHERE id=%s',
                           (bool(sent['enabled']), customer_id))
                if not sent['enabled']:
                    db.execute('DELETE FROM sessions WHERE user_id=%s', (customer_id,))
            safe_record(db, request, 'customer_update', user=user,
                        meta={'customer_id': customer_id,
                              'fields': sorted(changes) + (['enabled'] if 'enabled' in sent else [])})
            return customer_out(load(db, user, customer_id))

    @app.delete('/customers/{customer_id}')
    def delete_customer(customer_id: str, request: Request,
                        confirm: str = Query(min_length=1, max_length=64),
                        user=Depends(authenticate)):
        """Remove the customer and everything it owns. No archive (decision)."""
        superadmin(user)
        with connect() as db:
            row = load(db, user, customer_id)
            if confirm.strip().lower() != row['username']:
                raise HTTPException(422, 'Onay için müşterinin kullanıcı adını yazın')
            subs = db.execute(
                "SELECT s.*,d.hostname AS primary_hostname FROM subscriptions s"
                " LEFT JOIN domains d ON d.id=s.primary_domain_id"
                " WHERE s.owner_user_id=%s AND s.status<>'deleted' ORDER BY s.created_at",
                (customer_id,)).fetchall()
            # Refuse up front instead of failing half-way through.
            busy = db.execute(
                "SELECT 1 FROM sites s LEFT JOIN subscriptions sub ON sub.id=s.subscription_id"
                " WHERE (s.owner_id=%s OR sub.owner_user_id=%s)"
                " AND (s.state IN ('pending','provisioning') OR EXISTS (SELECT 1 FROM jobs j"
                "  WHERE j.site_id=s.id AND j.status IN ('queued','pending','running'))) LIMIT 1",
                (customer_id, customer_id)).fetchone()
        if busy:
            raise HTTPException(409, 'Müşterinin bir sitesi hâlâ kuruluyor ya da bir işlem sürüyor; '
                                     'bitince yeniden deneyin')
        destroy_subscription = app.state.subscription_destroy
        destroy_site = app.state.site_destroy
        removed = []
        for sub in subs:
            destroy_subscription(sub, user)
            removed.append(str(sub['primary_hostname'] or sub['id']))
        with connect() as db:
            # Sites assigned straight to the customer (legacy /sites path).
            leftovers = db.execute('SELECT id FROM sites WHERE owner_id=%s',
                                   (customer_id,)).fetchall()
        for item in leftovers:
            destroy_site(str(item['id']))
        with connect() as db:
            db.execute('DELETE FROM sessions WHERE user_id=%s', (customer_id,))
            db.execute(
                "UPDATE users SET enabled=false,deleted_at=now(),password_hash='!',"
                " username='~deleted~'||id,contact_name=NULL,company=NULL,email=NULL,"
                " phone=NULL,note=NULL WHERE id=%s", (customer_id,))
            safe_record(db, request, 'customer_delete', user=user,
                        meta={'customer_id': customer_id, 'subscriptions': removed})
        return {'status': 'deleted', 'id': customer_id, 'subscriptions': removed}

    @app.delete('/resellers/{reseller_id}')
    def delete_reseller(reseller_id: str, request: Request,
                        confirm: str = Query(min_length=1, max_length=64),
                        user=Depends(authenticate)):
        """Remove a reseller account. Refused while it still owns customers."""
        superadmin(user)
        with connect() as db:
            row = db.execute("SELECT id,username FROM users WHERE id=%s AND role='reseller'"
                             ' AND deleted_at IS NULL', (reseller_id,)).fetchone()
            if not row:
                raise HTTPException(404, 'Reseller not found')
            if confirm.strip().lower() != row['username']:
                raise HTTPException(422, 'Onay için bayinin kullanıcı adını yazın')
            owned = db.execute("SELECT count(*) AS n FROM users WHERE reseller_id=%s"
                               " AND role='customer' AND deleted_at IS NULL",
                               (reseller_id,)).fetchone()['n']
            subs = db.execute("SELECT count(*) AS n FROM subscriptions WHERE reseller_id=%s"
                              " AND status<>'deleted'", (reseller_id,)).fetchone()['n']
            if owned or subs:
                raise HTTPException(409, 'Bayinin %d müşterisi ve %d aboneliği var; önce bunları '
                                         'silin ya da başka bir bayiye taşıyın' % (owned, subs))
            db.execute('DELETE FROM sessions WHERE user_id=%s OR impersonator_id=%s',
                       (reseller_id, reseller_id))
            db.execute("UPDATE users SET enabled=false,deleted_at=now(),password_hash='!',"
                       " username='~deleted~'||id,contact_name=NULL,company=NULL,email=NULL,"
                       " phone=NULL,note=NULL WHERE id=%s", (reseller_id,))
            safe_record(db, request, 'reseller_delete', user=user,
                        meta={'reseller_id': reseller_id, 'username': row['username']})
        return {'status': 'deleted', 'id': reseller_id}
