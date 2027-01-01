"""Site alerts for customers and resellers (GET /alerts, POST /alerts/{id}/ack).

Server alerts (scope host/global/source without a site) stay with the
superadmin (/admin/alerts). A site alert (scope site, a row bound to a site,
or the subscription disk quota) is shown to whoever owns the site:

* the customer who owns the subscription (or the site, for a site without one),
* the reseller of that customer,
* the superadmin (everything).

Several collectors identify the site only inside ``detail`` (the malware
scanner by ``domain``, the egress monitor by the ``ks<hex>`` account, the
container check by the ``katman-<hex>`` container name, the disk quota by
``subscription_id``), so the owner is resolved at read time here; old rows are
covered too. Only a short, reviewed part of ``detail`` leaves the API.
"""
from __future__ import annotations

from uuid import UUID

from fastapi import Depends, HTTPException, Query

ALERT_LIMIT = 200

# Owner resolution for every alert a customer or reseller may see.
RESOLVED = """
SELECT a.id, a.rule, a.severity, a.status, a.summary, a.detail, a.opened_at, a.last_seen,
       a.acked_at, a.resolved_at, s.id AS site_id,
       coalesce(s.domain, a.detail->>'domain') AS domain,
       sub.id AS subscription_id,
       coalesce(sub.owner_user_id, s.owner_id) AS owner_id,
       sub.reseller_id AS sub_reseller, ou.reseller_id AS owner_reseller
  FROM alerts a
  LEFT JOIN LATERAL (
    SELECT s.* FROM sites s WHERE s.id = coalesce(
      a.site_id,
      (SELECT d.site_id::text FROM domains d
        WHERE d.hostname::text = a.detail->>'domain' AND d.status <> 'deleted'
          AND d.site_id IS NOT NULL ORDER BY (d.kind = 'alias') LIMIT 1),
      (SELECT s2.id FROM sites s2
        WHERE a.detail->>'account' ~ '^ks[0-9a-f]{18}$'
          AND replace(s2.id, '-', '') LIKE substr(a.detail->>'account', 3) || '%%' LIMIT 1),
      (SELECT s3.id FROM sites s3
        WHERE a.detail->>'container' = 'katman-' || replace(s3.id, '-', '') LIMIT 1))
  ) s ON TRUE
  LEFT JOIN subscriptions sub
         ON sub.id::text = coalesce(s.subscription_id::text, a.detail->>'subscription_id')
  LEFT JOIN users ou ON ou.id = coalesce(sub.owner_user_id, s.owner_id)
 WHERE (a.scope = 'site' OR a.rule IN ('disk_quota', 'db_quota', 'mail_quota')
        OR a.site_id IS NOT NULL)
"""


def scope_sql(user):
    """(SQL condition on the RESOLVED row, params) for the caller."""
    if user['role'] == 'superadmin':
        return 'TRUE', ()
    if user['role'] == 'reseller':
        return '(r.sub_reseller = %s OR r.owner_reseller = %s)', (user['id'], user['id'])
    return 'r.owner_id = %s', (user['id'],)


def open_count(db, user):
    """Open (unacknowledged, unresolved) site alerts the caller can see."""
    where, params = scope_sql(user)
    return db.execute('SELECT count(*)::int AS n FROM (' + RESOLVED + ") r WHERE r.status = 'open' AND "
                      + where, params).fetchone()['n']


def _items(detail):
    """A short, reviewed view of the alert detail: file paths or destinations."""
    detail = detail if isinstance(detail, dict) else {}
    out = []
    for finding in (detail.get('findings') or [])[:20]:
        if isinstance(finding, dict) and isinstance(finding.get('path'), str):
            out.append(finding['path'][:200])
    destinations = detail.get('destinations')
    if isinstance(destinations, dict):
        out.extend(str(key)[:80] for key in list(destinations)[:10])
    return out


def _out(row):
    def iso(value):
        return value.isoformat() if hasattr(value, 'isoformat') else value
    return {'id': str(row['id']), 'rule': row['rule'], 'severity': row['severity'],
            'status': row['status'], 'summary': row['summary'], 'domain': row['domain'],
            'site_id': row['site_id'],
            'subscription_id': str(row['subscription_id']) if row['subscription_id'] else None,
            'items': _items(row['detail']), 'opened_at': iso(row['opened_at']),
            'last_seen': iso(row['last_seen']), 'acked_at': iso(row['acked_at']),
            'resolved_at': iso(row['resolved_at'])}


def install_site_alerts(app, connect, authenticate):

    @app.get('/alerts')
    def list_site_alerts(status: str = Query('open', pattern='^(open|all)$'),
                         user=Depends(authenticate)):
        where, params = scope_sql(user)
        state = "r.status <> 'resolved'" if status == 'open' else 'TRUE'
        with connect() as db:
            rows = db.execute('SELECT * FROM (' + RESOLVED + ') r WHERE ' + state + ' AND ' + where
                              + ' ORDER BY r.opened_at DESC LIMIT %s', (*params, ALERT_LIMIT)).fetchall()
        alerts = [_out(row) for row in rows]
        live = [a for a in alerts if a['status'] != 'resolved']
        return {'alerts': alerts,
                'counts': {'open': sum(1 for a in live if a['status'] == 'open'),
                           'acknowledged': sum(1 for a in live if a['status'] == 'acknowledged'),
                           'critical': sum(1 for a in live if a['severity'] == 'critical')}}

    @app.post('/alerts/{alert_id}/ack')
    def acknowledge_site_alert(alert_id: UUID, user=Depends(authenticate)):
        """The owner marks a site alert as seen; the collector still resolves it
        when the condition clears, and reopens nothing until it recurs."""
        if user.get('legacy'):
            raise HTTPException(403, 'Operation unavailable for this account')
        where, params = scope_sql(user)
        with connect() as db:
            row = db.execute('SELECT * FROM (' + RESOLVED + ') r WHERE r.id = %s AND ' + where,
                             (str(alert_id), *params)).fetchone()
            if not row:
                raise HTTPException(404, 'Alert not found')
            if row['status'] == 'resolved':
                raise HTTPException(409, 'Alert already resolved')
            updated = db.execute(
                "UPDATE alerts SET status='acknowledged', acked_at=now(), acked_by=%s"
                " WHERE id=%s AND status='open' RETURNING id", (user.get('id'), str(alert_id))).fetchone()
            if updated:
                db.execute('INSERT INTO alert_ack(alert_id,user_id) VALUES(%s,%s)',
                           (str(alert_id), user.get('id')))
            current = db.execute('SELECT * FROM (' + RESOLVED + ') r WHERE r.id = %s',
                                 (str(alert_id),)).fetchone()
        return _out(current)
