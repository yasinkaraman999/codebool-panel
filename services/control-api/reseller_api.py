"""Reseller overview pages: aggregated list and detail.

``GET /resellers`` (superadmin) returns every live reseller with its quota
limits, live usage (same numbers app.py's ``usage()`` enforces), customer,
subscription and domain counts and the disk used by its customers'
subscriptions. ``GET /resellers/{id}`` adds the reseller's customers and
subscriptions; a reseller may read its own record.

Counting is done with grouped CTEs (one query for all resellers) and disk goes
through customer_api.disk_totals (one query for all customers), so the cost
does not grow with the number of resellers.
"""
from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from limits_core import row_limits
from customer_api import LIST_SQL, _iso, customer_out, disk_totals

LIMIT_KEYS = ('max_customers', 'max_sites', 'ram_mb', 'cpu_millis')


class ResellerPlans(BaseModel):
    model_config = ConfigDict(extra='forbid')
    # Empty list = every non-legacy plan.
    plan_keys: list[str] = Field(default_factory=list, max_length=50)

RESELLER_SQL = (
    "WITH cu AS (SELECT reseller_id,count(*)::int AS n FROM users"
    "   WHERE reseller_id IS NOT NULL AND deleted_at IS NULL GROUP BY reseller_id),"
    " si AS (SELECT u.reseller_id,count(*)::int AS n,coalesce(sum(s.ram_mb),0)::int AS ram,"
    "   coalesce(sum(s.cpu_millis),0)::int AS cpu FROM sites s JOIN users u ON u.id=s.owner_id"
    "   WHERE u.reseller_id IS NOT NULL GROUP BY u.reseller_id),"
    " sub AS (SELECT u.reseller_id,count(*)::int AS n FROM subscriptions s"
    "   JOIN users u ON u.id=s.owner_user_id"
    "   WHERE s.status<>'deleted' AND u.reseller_id IS NOT NULL GROUP BY u.reseller_id),"
    " dom AS (SELECT u.reseller_id,count(*)::int AS n FROM domains d"
    "   JOIN subscriptions s ON s.id=d.subscription_id JOIN users u ON u.id=s.owner_user_id"
    "   WHERE s.status<>'deleted' AND d.status<>'deleted' AND u.reseller_id IS NOT NULL"
    "   GROUP BY u.reseller_id)"
    " SELECT r.id,r.username,r.enabled,r.created_at,r.contact_name,r.company,r.email,"
    "  r.phone,r.note,(q.reseller_id IS NOT NULL) AS has_quota,"
    "  coalesce(q.max_customers,0) AS q_customers,coalesce(q.max_sites,0) AS q_sites,"
    "  coalesce(q.ram_mb,0) AS q_ram,coalesce(q.cpu_millis,0) AS q_cpu,"
    "  coalesce(cu.n,0) AS customer_count,coalesce(si.n,0) AS site_count,"
    "  coalesce(si.ram,0) AS ram_used,coalesce(si.cpu,0) AS cpu_used,"
    "  coalesce(sub.n,0) AS subscription_count,coalesce(dom.n,0) AS domain_count"
    " FROM users r LEFT JOIN reseller_quotas q ON q.reseller_id=r.id"
    " LEFT JOIN cu ON cu.reseller_id=r.id LEFT JOIN si ON si.reseller_id=r.id"
    " LEFT JOIN sub ON sub.reseller_id=r.id LEFT JOIN dom ON dom.reseller_id=r.id"
    " WHERE r.role='reseller' AND r.deleted_at IS NULL")


def rollup_disk(owner_to_reseller, totals):
    """Sum per-customer ``disk_totals`` into ``{reseller_id: (used, limit_mb, unlimited)}``.
    One unlimited customer subscription makes the reseller total unlimited."""
    out = {}
    for owner_id, (used, limit, unlimited) in totals.items():
        reseller_id = owner_to_reseller.get(owner_id)
        if reseller_id is None:
            continue
        entry = out.setdefault(reseller_id, [0, 0, False])
        entry[0] += int(used or 0)
        entry[1] += int(limit or 0)
        entry[2] = entry[2] or bool(unlimited)
    return {key: tuple(value) for key, value in out.items()}


def reseller_out(row, disk=(0, 0, False)):
    used, limit, unlimited = disk
    return {
        'id': row['id'],
        'username': row['username'],
        'enabled': bool(row['enabled']),
        'created_at': _iso(row.get('created_at')),
        'contact_name': row.get('contact_name'),
        'company': row.get('company'),
        'email': row.get('email'),
        'phone': row.get('phone'),
        'note': row.get('note'),
        'has_quota': bool(row.get('has_quota')),
        'limits': {'max_customers': int(row['q_customers']), 'max_sites': int(row['q_sites']),
                   'ram_mb': int(row['q_ram']), 'cpu_millis': int(row['q_cpu'])},
        # Same keys and meaning as GET /resellers/{id}/quota -> usage.
        'usage': {'max_customers': int(row['customer_count']), 'max_sites': int(row['site_count']),
                  'ram_mb': int(row['ram_used']), 'cpu_millis': int(row['cpu_used'])},
        'customers': int(row['customer_count']),
        'sites': int(row['site_count']),
        'subscriptions': int(row['subscription_count']),
        'domains': int(row['domain_count']),
        'disk_used_bytes': int(used or 0),
        'disk_limit_mb': int(limit or 0),
        'disk_unlimited': bool(unlimited),
    }


def totals_of(items):
    """Page-head numbers for the list view."""
    def total(key):
        return sum(int(item[key]) for item in items)
    return {
        'resellers': len(items),
        'active': sum(1 for item in items if item['enabled']),
        'customers': total('customers'),
        'sites': total('sites'),
        'subscriptions': total('subscriptions'),
        'domains': total('domains'),
        'disk_used_bytes': total('disk_used_bytes'),
        'limits': {key: sum(int(item['limits'][key]) for item in items) for key in LIMIT_KEYS},
        'usage': {key: sum(int(item['usage'][key]) for item in items) for key in LIMIT_KEYS},
    }


def install_resellers(app, connect, authenticate, superadmin):

    def collect(db, where, params):
        rows = db.execute(RESELLER_SQL + where + ' ORDER BY r.username LIMIT 1000',
                          params).fetchall()
        ids = [row['id'] for row in rows]
        owners = {}
        if ids:
            for owner in db.execute(
                    "SELECT id,reseller_id FROM users WHERE reseller_id = ANY(%s)"
                    " AND role='customer' AND deleted_at IS NULL", (ids,)).fetchall():
                owners[owner['id']] = owner['reseller_id']
        disks = rollup_disk(owners, disk_totals(db, list(owners)))
        return [reseller_out(row, disks.get(row['id'], (0, 0, False))) for row in rows]

    @app.get('/resellers')
    def list_resellers(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            items = collect(db, '', ())
        return {'resellers': items, 'totals': totals_of(items)}

    @app.get('/resellers/{reseller_id}/plans')
    def get_reseller_plans(reseller_id: str, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            if not db.execute("SELECT 1 FROM users WHERE id=%s AND role='reseller'",
                              (reseller_id,)).fetchone():
                raise HTTPException(404, 'Reseller not found')
            chosen = [row['plan_key'] for row in db.execute(
                'SELECT plan_key FROM reseller_plans WHERE reseller_id=%s ORDER BY plan_key',
                (reseller_id,)).fetchall()]
            plans = [{'key': row['key'], 'name': row['name']} for row in db.execute(
                "SELECT key,name FROM service_plans WHERE key <> 'legacy' ORDER BY key").fetchall()]
        return {'plan_keys': chosen, 'all_plans': not chosen, 'plans': plans}

    @app.put('/resellers/{reseller_id}/plans')
    def put_reseller_plans(reseller_id: str, body: ResellerPlans, user=Depends(authenticate)):
        superadmin(user)
        keys = sorted(set(body.plan_keys))
        if 'legacy' in keys:
            raise HTTPException(422, 'Gizli legacy planı bayiye açılamaz.')
        with connect() as db:
            if not db.execute("SELECT 1 FROM users WHERE id=%s AND role='reseller'",
                              (reseller_id,)).fetchone():
                raise HTTPException(404, 'Reseller not found')
            known = {row['key'] for row in db.execute(
                'SELECT key FROM service_plans WHERE key = ANY(%s)', (keys,)).fetchall()}
            if known != set(keys):
                raise HTTPException(422, 'Bilinmeyen plan: ' + ', '.join(sorted(set(keys) - known)))
            db.execute('DELETE FROM reseller_plans WHERE reseller_id=%s', (reseller_id,))
            for key in keys:
                db.execute('INSERT INTO reseller_plans(reseller_id,plan_key) VALUES(%s,%s)',
                           (reseller_id, key))
        return {'plan_keys': keys, 'all_plans': not keys}

    @app.get('/resellers/{reseller_id}')
    def get_reseller(reseller_id: str, user=Depends(authenticate)):
        if user['role'] != 'superadmin' and not (user['role'] == 'reseller'
                                                 and user['id'] == reseller_id):
            raise HTTPException(404, 'Reseller not found')
        with connect() as db:
            found = collect(db, ' AND r.id=%s', (reseller_id,))
            if not found:
                raise HTTPException(404, 'Reseller not found')
            customers = db.execute(LIST_SQL + ' AND u.reseller_id=%s ORDER BY u.username LIMIT 1000',
                                   (reseller_id,)).fetchall()
            disks = disk_totals(db, [row['id'] for row in customers])
            subs = db.execute(
                "SELECT s.id,s.status,s.plan_key,s.created_at,s.limits,s.addon_limits,s.usage,s.hosting_kind,"
                " p.name AS plan_name,d.hostname AS primary_hostname,"
                " u.id AS customer_id,u.username AS customer_username"
                " FROM subscriptions s JOIN users u ON u.id=s.owner_user_id"
                " LEFT JOIN service_plans p ON p.key=s.plan_key"
                " LEFT JOIN domains d ON d.id=s.primary_domain_id"
                " WHERE u.reseller_id=%s AND s.status<>'deleted'"
                " ORDER BY s.created_at DESC LIMIT 500", (reseller_id,)).fetchall()
        out = found[0]
        out['customer_list'] = []
        for row in customers:
            used, limit, unlimited = disks.get(row['id'], (0, 0, False))
            out['customer_list'].append(customer_out({
                **row, 'disk_used_bytes': used, 'disk_limit_mb': limit,
                'disk_unlimited': unlimited}))
        out['subscription_list'] = [{
            'id': str(s['id']), 'status': s['status'], 'plan_key': s['plan_key'],
            'plan_name': s['plan_name'], 'hosting_kind': s['hosting_kind'],
            'primary_hostname': str(s['primary_hostname']) if s['primary_hostname'] else None,
            'customer_id': s['customer_id'], 'customer_username': s['customer_username'],
            'created_at': _iso(s['created_at']), 'limits': row_limits(s), 'usage': s['usage'],
        } for s in subs]
        return out
