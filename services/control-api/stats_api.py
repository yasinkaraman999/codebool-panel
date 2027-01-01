"""Per-domain traffic statistics API (reads ``domain_stats_hourly``).

The API is read-only: aggregation belongs to the bounded root oneshot
``cloudpanel-logstats-job`` (every five minutes). This module only:

* resolves the caller against the subscription domain authority (same RBAC as
  the Logs tab: superadmin, owning reseller, own customer),
* aggregates at most 745 hourly rows in Python for ``24h|7d|30d``,
* exposes a superadmin-only bounded rebuild that runs the same job for one
  domain with a line/time cap.

Retention is 90 days and is enforced by the job. No raw log line, request or
credential is stored: only counters, top-20 lists and an ms latency histogram.

Integration: ``install_stats(app, connect, authenticate, superadmin)``.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone
from uuid import UUID

from fastapi import Depends, HTTPException, Query

from logs_api import RateLimiter

JOB = os.environ.get('CLOUDPANEL_LOGSTATS_JOB',
                     '/usr/local/sbin/cloudpanel-logstats-job')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
RETENTION_DAYS = 90
RANGES = {'24h': (24, 'hour'), '7d': (7, 'day'), '30d': (30, 'day')}
HIST_EDGES_MS = (5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000)
UUID_RE = re.compile(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')


def _scope(user):
    if user.get('role') == 'superadmin' or user.get('legacy'):
        return 'TRUE', ()
    if user.get('role') == 'reseller':
        return 'sub.reseller_id=%s', (user.get('id'),)
    return 'sub.owner_user_id=%s', (user.get('id'),)


def default_load_domain(connect, user, domain_id):
    if not UUID_RE.match(str(domain_id or '')):
        raise HTTPException(404, 'Alan adı bulunamadı')
    where, params = _scope(user)
    with connect() as db:
        row = db.execute(
            'SELECT d.id AS domain_id,d.hostname,d.site_id,d.subscription_id,'
            ' sub.owner_user_id,sub.reseller_id,'
            ' sub.status AS subscription_status'
            ' FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id'
            " WHERE d.id=%s AND d.status<>'deleted' AND sub.status<>'deleted'"
            ' AND (' + where + ')', (str(domain_id), *params)).fetchone()
    if not row:
        raise HTTPException(404, 'Alan adı bulunamadı')
    return row


def p95_ms(hist):
    total = sum(int(value or 0) for value in hist or [])
    if not total:
        return None
    target = total * 0.95
    seen = 0
    for index, count in enumerate(hist):
        seen += int(count or 0)
        if seen >= target:
            if index < len(HIST_EDGES_MS):
                return float(HIST_EDGES_MS[index])
            return float(HIST_EDGES_MS[-1])
    return float(HIST_EDGES_MS[-1])


def _merge_top(target, top):
    for key in ('urls', 'ips', 'uas', 'statuses', 'bots'):
        bucket = target.setdefault(key, {})
        for item in (top or {}).get(key) or []:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                continue
            value, count = str(item[0]), int(item[1])
            bucket[value] = bucket.get(value, 0) + count


def _tidy_top(target, limit=20):
    """Stable shape: all dimensions are always present."""
    out = {}
    for key in ('urls', 'ips', 'uas', 'statuses', 'bots'):
        bucket = target.get(key) or {}
        out[key] = [{'value': value, 'count': count}
                    for value, count in
                    sorted(bucket.items(),
                           key=lambda item: (-item[1], item[0]))[:limit]]
    return out


def _merge_hist(left, right):
    size = len(HIST_EDGES_MS) + 1
    left = list(left or [0] * size)
    right = list(right or [0] * size)
    if len(left) != size:
        left = (left + [0] * size)[:size]
    if len(right) != size:
        right = (right + [0] * size)[:size]
    return [int(a) + int(b) for a, b in zip(left, right)]


def _iso(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
    return value


def aggregate_rows(rows, anchor, points, step):
    """Aggregate DB rows into summary + a gap-free series of ``points``."""
    summary = {'requests': 0, 'bytes': 0, 'pageviews': 0, 'bot_requests': 0,
               # Requests of the hours in which bots were told apart (089).
               'measured_requests': 0,
               'statuses': {'2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0},
               'top': {}, 'latency': {'count': 0, 'sum': 0.0, 'max': 0.0,
                                      'hist': [0] * (len(HIST_EDGES_MS) + 1)}}
    if step == 'hour':
        start = anchor - timedelta(hours=points - 1)
        keys = [(start + timedelta(hours=index)).replace(
            minute=0, second=0, microsecond=0) for index in range(points)]
    else:
        anchor_day = anchor.replace(hour=0, minute=0, second=0, microsecond=0)
        start = anchor_day - timedelta(days=points - 1)
        keys = [start + timedelta(days=index) for index in range(points)]
    series = {key: {'requests': 0, 'bytes': 0, 'pageviews': 0,
                    'statuses': {'2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0}}
              for key in keys}
    for row in rows:
        hour = row['hour']
        hour = hour.astimezone(timezone.utc) if hour.tzinfo else \
            hour.replace(tzinfo=timezone.utc)
        key = hour.replace(minute=0, second=0, microsecond=0) if step == 'hour' \
            else hour.replace(hour=0, minute=0, second=0, microsecond=0)
        summary['requests'] += int(row.get('requests') or 0)
        summary['bytes'] += int(row.get('bytes') or 0)
        if row.get('bot_requests') is not None:
            summary['measured_requests'] += int(row.get('requests') or 0)
            summary['pageviews'] += int(row.get('pageviews') or 0)
            summary['bot_requests'] += int(row['bot_requests'])
        for name, value in (row.get('statuses') or {}).items():
            if name in summary['statuses']:
                summary['statuses'][name] += int(value or 0)
            elif isinstance(name, str) and name.endswith('xx'):
                summary['statuses'].setdefault(name, 0)
                summary['statuses'][name] += int(value or 0)
        _merge_top(summary['top'], row.get('top'))
        latency = row.get('latency') or {}
        summary['latency']['count'] += int(latency.get('count') or 0)
        summary['latency']['sum'] += float(latency.get('sum') or 0.0)
        summary['latency']['max'] = max(summary['latency']['max'],
                                        float(latency.get('max') or 0.0))
        summary['latency']['hist'] = _merge_hist(
            summary['latency']['hist'], latency.get('hist'))
        if key in series:
            point = series[key]
            point['requests'] += int(row.get('requests') or 0)
            point['bytes'] += int(row.get('bytes') or 0)
            point['pageviews'] += int(row.get('pageviews') or 0)
            for name, value in (row.get('statuses') or {}).items():
                if name in point['statuses']:
                    point['statuses'][name] += int(value or 0)
    request = summary['requests']
    errors = summary['statuses'].get('4xx', 0) + summary['statuses'].get('5xx', 0)
    return {
        'summary': {
            'requests': request,
            'bytes': summary['bytes'],
            'pageviews': summary['pageviews'],
            'bot_requests': summary['bot_requests'],
            'measured_requests': summary['measured_requests'],
            'statuses': summary['statuses'],
            'error_rate': round(errors / request, 4) if request else 0.0,
            'p95_ms': p95_ms(summary['latency'].get('hist')),
            'latency_samples': summary['latency']['count'],
        },
        'series': [{'ts': _iso(key), **series[key]} for key in keys],
        'top': _tidy_top(summary['top']),
    }


def default_runner(domain_id):
    try:
        result = subprocess.run(
            ['/usr/bin/sudo', '-n', JOB, '--domain', str(domain_id),
             '--rebuild', '--max-lines', '200000', '--max-seconds', '60'],
            capture_output=True, timeout=150, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        raise HTTPException(503, 'İstatistik işi çalıştırılamadı') from None
    try:
        data = json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        data = {}
    if result.returncode or data.get('status') != 'ok':
        raise HTTPException(503, 'İstatistik işi başarısız oldu')
    return {'status': 'ok', 'domains': int(data.get('domains') or 0),
            'lines': int(data.get('lines') or 0),
            'buckets': int(data.get('buckets') or 0),
            'retained': int(data.get('retained') or 0)}


def install_stats(app, connect, authenticate, superadmin, load_domain=None,
                  runner=None, limiter=None, audit=None):
    """Mount the per-domain statistics surface. ``app.py`` wiring is out of scope."""
    load = load_domain or (lambda user, domain_id: default_load_domain(
        connect, user, domain_id))
    run = runner or default_runner
    limiter = limiter or RateLimiter({'stats': 120, 'rebuild': 3})

    def audit_event(row, user, event, detail):
        if audit is not None:
            audit(row, user, event, detail)
            return
        raw = json.dumps(detail, ensure_ascii=True, separators=(',', ':'))
        with connect() as db:
            db.execute(
                'INSERT INTO subscription_events(subscription_id,domain_id,'
                ' actor_id,event,detail) VALUES(%s,%s,%s,%s,%s::jsonb)',
                (row.get('subscription_id'), row.get('domain_id'),
                 (user or {}).get('id'), event, raw))

    @app.get('/domains/{domain_id}/stats')
    def domain_stats(domain_id: str,
                     window: str = Query('24h', alias='range',
                                         pattern='^(24h|7d|30d)$'),
                     user=Depends(authenticate)):
        limiter.take(user.get('id'), 'stats')
        row = load(user, domain_id)
        points, step = RANGES[window]
        with connect() as db:
            # Truncate in UTC explicitly: the session time zone may be
            # Europe/Istanbul, and a +03:00 hour boundary would never match the
            # UTC-aligned rows the parser writes.
            anchor = db.execute(
                "SELECT date_trunc('hour', now() AT TIME ZONE 'UTC')"
                " AT TIME ZONE 'UTC' AS anchor").fetchone()['anchor']
            if step == 'hour':
                start = anchor - timedelta(hours=points - 1)
            else:
                start = anchor.replace(hour=0, minute=0, second=0,
                                       microsecond=0) - timedelta(days=points - 1)
            rows = db.execute(
                'SELECT hour,requests,bytes,pageviews,bot_requests,statuses,top,latency'
                ' FROM domain_stats_hourly WHERE domain_id=%s AND hour>=%s'
                ' ORDER BY hour', (str(row['domain_id']), start)).fetchall()
            window_of = ' FROM domain_visitors WHERE domain_id=%s AND day>=%s AND last_seen>=%s'
            key = (str(row['domain_id']), start.astimezone(timezone.utc).date(), start)
            countries = db.execute(
                'SELECT country,count(DISTINCT visitor) AS n' + window_of
                + ' GROUP BY country ORDER BY n DESC,country', key).fetchall()
            people = db.execute('SELECT count(DISTINCT visitor) AS n' + window_of,
                                key).fetchone()['n']
            daily = {} if step == 'hour' else {
                item['day'].isoformat(): item['n'] for item in db.execute(
                    'SELECT day,count(*) AS n' + window_of + ' GROUP BY day', key).fetchall()}
        data = aggregate_rows(rows, anchor, points, step)
        data['summary']['visitors'] = people
        data['top']['countries'] = [{'value': item['country'], 'count': item['n']}
                                    for item in countries[:50]]
        for point in data['series']:
            point['visitors'] = daily.get(point['ts'][:10], 0)
        return {
            'domain': row.get('hostname'),
            'range': window,
            **data,
            'retention_days': RETENTION_DAYS,
            'generated_at': _iso(datetime.now(timezone.utc)),
        }

    @app.post('/domains/{domain_id}/stats/rebuild')
    def rebuild_stats(domain_id: str, user=Depends(authenticate)):
        superadmin(user)
        limiter.take(user.get('id'), 'rebuild')
        row = load(user, domain_id)
        result = run(str(row['domain_id']))
        audit_event(row, user, 'stats.rebuild',
                    {'range': 'all', 'lines': int(result.get('lines') or 0),
                     'buckets': int(result.get('buckets') or 0)})
        return {'domain': row.get('hostname'), 'range': 'all',
                'rebuild': result, 'retention_days': RETENTION_DAYS}

    return run


__all__ = ['install_stats', 'aggregate_rows', 'p95_ms', 'RETENTION_DAYS', 'UUID']
