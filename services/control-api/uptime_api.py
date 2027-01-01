"""Site availability (uptime %) derived from `site_down` alert history.

No sampling table: the exporter opens a `site_down` alert after two failed
local probes and resolves it after two healthy ones, so downtime over a window
is the overlap of those alerts' [opened_at, resolved_at or now] intervals with
the window, bounded below by the site's creation time.

The current state comes from the root collector's latest probe snapshot,
`/run/cloudpanel-metrics/uptime.json` (0644 in a 0755 directory, the same
read pattern mail_domain_api uses for mail-limit.json). It works while the
exporter is down; a snapshot older than three cycles is ignored.

Routes:
* GET /admin/uptime?days=30           superadmin, every site
* GET /sites/{site_id}/uptime?days=30 owner customer, their reseller, superadmin
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Query

UPTIME_SNAPSHOT = os.getenv('CONTROL_UPTIME_SNAPSHOT', '/run/cloudpanel-metrics/uptime.json')
SNAPSHOT_STALE_SECONDS = 180
OUTAGE_LIMIT = 20
SITE_LIMIT = 1000
ERROR_CLASSES = ('timeout', 'refused', 'connect', 'tls', 'protocol', 'http_5xx', 'error')


def _utc(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


def _iso(value):
    value = _utc(value)
    return value.isoformat().replace('+00:00', 'Z') if value else None


def downtime_seconds(intervals, window_start, window_end, created_at=None):
    """Seconds covered by the union of intervals inside [start, end].

    `intervals` are (opened_at, resolved_at|None) pairs; an open interval runs
    to `window_end`. Overlapping intervals are merged, so nothing is counted
    twice. The window starts no earlier than `created_at`.
    """
    start = _utc(window_start)
    end = _utc(window_end)
    if created_at is not None:
        start = max(start, _utc(created_at))
    if end <= start:
        return 0.0
    clipped = []
    for opened, resolved in intervals:
        opened = _utc(opened)
        closed = _utc(resolved) or end
        lo, hi = max(opened, start), min(closed, end)
        if hi > lo:
            clipped.append((lo, hi))
    clipped.sort()
    total = 0.0
    current = None
    for lo, hi in clipped:
        if current and lo <= current[1]:
            current = (current[0], max(current[1], hi))
            continue
        if current:
            total += (current[1] - current[0]).total_seconds()
        current = (lo, hi)
    if current:
        total += (current[1] - current[0]).total_seconds()
    return total


def uptime_percent(intervals, window_start, window_end, created_at=None):
    """(percent rounded to 3 decimals or None, downtime seconds)."""
    start = _utc(window_start)
    if created_at is not None:
        start = max(start, _utc(created_at))
    span = (_utc(window_end) - start).total_seconds()
    down = downtime_seconds(intervals, window_start, window_end, created_at)
    if span <= 0:
        return None, 0.0
    return round(max(0.0, 100.0 * (1.0 - down / span)), 3), down


def read_snapshot(path=None, clock=time.time):
    """{site_id: probe entry} from a fresh uptime.json; {} when absent/stale."""
    path = path or UPTIME_SNAPSHOT
    try:
        with open(path, 'rb') as handle:
            age = clock() - os.fstat(handle.fileno()).st_mtime
            data = json.loads(handle.read(2 * 1024 * 1024).decode('utf-8'))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or data.get('ok') is not True or age > SNAPSHOT_STALE_SECONDS:
        return {}
    found = {}
    for item in data.get('sites') if isinstance(data.get('sites'), list) else []:
        if not isinstance(item, dict) or not isinstance(item.get('site_id'), str):
            continue
        status = item.get('status')
        error = item.get('error')
        found[item['site_id']] = {
            'up': item.get('up') if isinstance(item.get('up'), bool) else None,
            'status': status if isinstance(status, int) and not isinstance(status, bool) else None,
            'error': error if error in ERROR_CLASSES else None,
            'ms': item.get('ms') if isinstance(item.get('ms'), int) else None,
            'checked_at': str(item['checked_at'])[:40] if item.get('checked_at') else None,
            'skipped': item.get('skipped')
            if item.get('skipped') in ('suspended', 'stopped', 'budget') else None,
        }
    return found


def current_status(site, probe, open_alert):
    """One of up/down/failing/stopped/suspended/not_ready/unknown."""
    if site.get('suspended'):
        return 'suspended'
    if site.get('state') != 'ready':
        return 'not_ready'
    if open_alert:
        return 'down'
    if (probe or {}).get('skipped') == 'stopped':
        return 'stopped'
    if probe and probe.get('up') is True:
        return 'up'
    if probe and probe.get('up') is False:
        return 'failing'
    return 'unknown'


SITES_SQL = (
    'SELECT s.id, s.domain, s.kind, s.state, s.created_at, s.owner_id,'
    ' u.reseller_id,'
    ' (EXISTS (SELECT 1 FROM domains d WHERE d.site_id = s.id AND d.hostname = s.domain'
    "          AND d.status = 'suspended')"
    "  OR EXISTS (SELECT 1 FROM subscriptions sub WHERE sub.id = s.subscription_id"
    "          AND sub.status = 'suspended')) AS suspended"
    ' FROM sites s LEFT JOIN users u ON u.id = s.owner_id')

ALERTS_SQL = (
    "SELECT site_id, opened_at, resolved_at, status, detail FROM alerts"
    " WHERE rule = 'site_down' AND site_id IS NOT NULL"
    " AND opened_at < %s AND (resolved_at IS NULL OR resolved_at > %s)")


def _outage(row, now):
    detail = row.get('detail') if isinstance(row.get('detail'), dict) else {}
    end = _utc(row.get('resolved_at'))
    status = detail.get('status')
    error = detail.get('error')
    return {
        'start': _iso(row['opened_at']), 'end': _iso(end), 'ongoing': end is None,
        'duration_seconds': int(((end or now) - _utc(row['opened_at'])).total_seconds()),
        'http_status': status if isinstance(status, int) and not isinstance(status, bool) else None,
        'error': error if error in ERROR_CLASSES else None,
    }


def summarize(site, rows, probe, window_start, now):
    intervals = [(row['opened_at'], row.get('resolved_at')) for row in rows]
    percent, down = uptime_percent(intervals, window_start, now, site.get('created_at'))
    open_alert = any(row.get('resolved_at') is None for row in rows)
    probe = probe or {}
    return {
        'site_id': site['id'], 'domain': site['domain'], 'kind': site.get('kind'),
        'status': current_status(site, probe, open_alert),
        'uptime_percent': percent, 'downtime_seconds': int(down),
        'outages': len(rows),
        'last_check': probe.get('checked_at'), 'http_status': probe.get('status'),
        'error': probe.get('error'), 'response_ms': probe.get('ms'),
    }


def install_uptime(app, connect, authenticate, superadmin, visible_site,
                   snapshot_path=None, clock=None):
    now_fn = clock or (lambda: datetime.now(timezone.utc))

    def window(days):
        now = now_fn()
        return now - timedelta(days=days), now

    @app.get('/admin/uptime')
    def admin_uptime(days: int = Query(30, ge=1, le=90), user=Depends(authenticate)):
        superadmin(user)
        start, now = window(days)
        with connect() as db:
            sites = db.execute(SITES_SQL + ' ORDER BY s.domain LIMIT %s', (SITE_LIMIT,)).fetchall()
            alerts = db.execute(ALERTS_SQL, (now, start)).fetchall()
        by_site = {}
        for row in alerts:
            by_site.setdefault(row['site_id'], []).append(row)
        probes = read_snapshot(snapshot_path)
        items = [summarize(site, by_site.get(site['id'], []), probes.get(site['id']), start, now)
                 for site in sites if site.get('kind')]
        counts = {}
        for item in items:
            counts[item['status']] = counts.get(item['status'], 0) + 1
        return {'days': days, 'generated_at': _iso(now), 'probe_available': bool(probes),
                'counts': counts, 'sites': items}

    @app.get('/sites/{site_id}/uptime')
    def site_uptime(site_id: str, days: int = Query(30, ge=1, le=90), user=Depends(authenticate)):
        if len(site_id) > 64:
            raise HTTPException(404, 'Site bulunamadı')
        start, now = window(days)
        with connect() as db:
            site = db.execute(SITES_SQL + ' WHERE s.id = %s', (site_id,)).fetchone()
            if not site or not visible_site(user, site):
                raise HTTPException(404, 'Site bulunamadı')
            rows = db.execute(ALERTS_SQL + ' AND site_id = %s ORDER BY opened_at DESC',
                              (now, start, site_id)).fetchall()
        probes = read_snapshot(snapshot_path)
        result = summarize(site, rows, probes.get(site_id), start, now)
        result.update(days=days, generated_at=_iso(now),
                      recent_outages=[_outage(row, now) for row in rows[:OUTAGE_LIMIT]])
        return result
