"""Superadmin monitoring surface.

The browser never talks to the exporter: the API proxies the loopback JSON
summary with a hard timeout, so a dead exporter degrades to DB-backed alert
data instead of a broken page. Every route is superadmin-only and no response
contains credentials, helper output or webhook configuration.
"""
from __future__ import annotations

import json
import math
import re
import time
import urllib.error
import urllib.request
from collections import deque
from datetime import datetime, timezone
from uuid import UUID

from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, StrictFloat, StrictInt

DEFAULT_EXPORTER = 'http://127.0.0.1:18081'
EXPORT_TIMEOUT = 2
ALERT_LIMIT = 100
WINDOW_SECONDS = 300
# A 60 s p95 over ~25 requests is the slowest request, not a percentile. The
# latency block therefore uses a five-minute window and publishes the sample
# count so the exporter can refuse to open an alert on too little evidence.
LATENCY_WINDOW_SECONDS = 300
LATENCY_SAMPLES = 4096
TEST_WEBHOOK_TIMEOUT = 10
TEST_WEBHOOK_THROTTLE = 5
SAFE_ERROR = re.compile(r'^[a-z0-9_]{1,40}$')


def _utc(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).isoformat().replace('+00:00', 'Z')
    return value


def _alert(row):
    return {
        'id': row['id'],
        'fingerprint': row['fingerprint'],
        'rule': row['rule'],
        'severity': row['severity'],
        'status': row['status'],
        'scope': row['scope'],
        'site_id': row['site_id'],
        'domain': row.get('domain'),
        'summary': row['summary'],
        'value': row.get('value'),
        'threshold': row.get('threshold'),
        'first_seen': _utc(row.get('first_seen')),
        'last_seen': _utc(row.get('last_seen')),
        'opened_at': _utc(row.get('opened_at')),
        'resolved_at': _utc(row.get('resolved_at')),
        'acked_at': _utc(row.get('acked_at')),
        'repeat_count': row.get('repeat_count') or 0,
        'detail': row.get('detail') if isinstance(row.get('detail'), dict) else {},
    }


def post_json(url, timeout=TEST_WEBHOOK_TIMEOUT, body=b'{}', opener=urllib.request.urlopen):
    """POST a small JSON body to the loopback exporter. Never raises."""
    request = urllib.request.Request(url, data=body, method='POST',
                                     headers={'Content-Type': 'application/json'})
    try:
        with opener(request, timeout=timeout) as response:
            payload = json.loads(response.read(65536))
        return payload if isinstance(payload, dict) else None
    except Exception:
        return None


def fetch_summary(url=DEFAULT_EXPORTER + '/summary?range=1h', timeout=EXPORT_TIMEOUT,
                  opener=urllib.request.urlopen):
    """Loopback read with a short timeout. Never raises to the caller."""
    try:
        with opener(url, timeout=timeout) as response:
            payload = json.loads(response.read(2 * 1024 * 1024))
        if not isinstance(payload, dict):
            raise ValueError('unexpected summary')
        return payload
    except Exception:
        return None


RESOURCE_CATEGORIES = ('site', 'database', 'mail', 'web', 'panel', 'dns', 'system')


def _sum_points(series_list):
    """Add aligned [ts, value] series point-wise (by timestamp)."""
    total = {}
    for points in series_list:
        for ts, value in points or []:
            total[ts] = total.get(ts, 0.0) + float(value)
    return [[ts, round(total[ts], 2)] for ts in sorted(total)]


def build_resource_report(report, sites, subscriptions, range_name='1h'):
    """Join exporter resource groups with sites/subscriptions.

    Site groups are keyed by the first 18 hex digits of the site id (the
    Linux user ks<hex18>). Groups whose site no longer exists are dropped when
    they hold nothing, otherwise kept as "Bilinmeyen site" so RAM is never
    hidden.
    """
    by_prefix = {str(site['id']).replace('-', '')[:18]: site for site in sites}
    subs = {row['id']: dict(row, sites=[]) for row in subscriptions}
    groups = []
    orphan_sites = []
    for raw in report.get('groups') or []:
        group = dict(raw)
        category = group.get('category')
        if category not in RESOURCE_CATEGORIES:
            category = group['category'] = 'system'
        if category == 'site':
            prefix = str(group.get('key', ''))[5:]
            site = by_prefix.get(prefix)
            if site is None:
                # A deleted site can leave an empty slice behind: hide it
                # unless it really holds memory (>= 1 MiB) or burns CPU.
                if (group.get('memory_bytes') or 0) < 1048576 and not (group.get('cpu_percent') or 0):
                    continue
                group['label'] = 'Bilinmeyen site (' + prefix[:8] + ')'
                orphan_sites.append(group)
            else:
                group['label'] = site['domain']
                group['site_id'] = site['id']
                group['kind'] = site.get('kind')
                group['ram_limit_mb'] = site.get('ram_mb')
                sub = subs.get(site.get('subscription_id'))
                if sub is not None:
                    group['subscription_id'] = sub['id']
                    sub['sites'].append(group)
                else:
                    orphan_sites.append(group)
        groups.append(group)
    sub_rows = []
    for sub in subs.values():
        members = sub.pop('sites')
        if not members:
            continue
        cpu_values = [m.get('cpu_percent') for m in members if m.get('cpu_percent') is not None]
        sub_rows.append(dict(
            sub,
            label=sub.get('primary_domain') or members[0]['label'],
            site_count=len(members),
            memory_bytes=sum(m.get('memory_bytes') or 0 for m in members),
            swap_bytes=sum(m.get('swap_bytes') or 0 for m in members),
            cpu_percent=round(sum(cpu_values), 2) if cpu_values else None,
            memory_points=_sum_points([m.get('memory_points') for m in members]),
            cpu_points=_sum_points([m.get('cpu_points') for m in members]),
            sites=sorted(({k: m.get(k) for k in ('key', 'label', 'kind', 'site_id', 'runtime',
                                                  'memory_bytes', 'swap_bytes', 'cpu_percent',
                                                  'ram_limit_mb', 'memory_points')}
                          for m in members), key=lambda m: -(m['memory_bytes'] or 0)),
        ))
    sub_rows.sort(key=lambda row: -row['memory_bytes'])
    categories = {}
    for group in groups:
        entry = categories.setdefault(group['category'], {'memory_bytes': 0, 'swap_bytes': 0,
                                                          'cpu_percent': 0.0, 'count': 0})
        entry['memory_bytes'] += group.get('memory_bytes') or 0
        entry['swap_bytes'] += group.get('swap_bytes') or 0
        entry['cpu_percent'] = round(entry['cpu_percent'] + (group.get('cpu_percent') or 0), 2)
        entry['count'] += 1
    return {
        'status': 'ok',
        'range': range_name,
        'collected_at': report.get('collected_at'),
        'cpus': report.get('cpus'),
        'host': report.get('host') or {},
        'categories': categories,
        'subscriptions': sub_rows,
        'unassigned_sites': [g for g in orphan_sites],
        'services': [g for g in groups if g['category'] != 'site'],
    }


# Panel-editable alert thresholds (metric_thresholds, migration 061).
# prefix, label, storage unit, low, high, direction, default warn, default
# crit, UI factor, UI unit. 'high': a higher value is worse (warn < crit);
# 'low': a lower value is worse (warn > crit). Mirrors the exporter's
# THRESHOLDS/THRESHOLD_BOUNDS (pinned by a test).
THRESHOLD_SPEC = (
    ('disk', 'Disk kullanımı', '%', 50.0, 99.9, 'high', 85.0, 95.0, 1, '%'),
    ('inode', 'Inode kullanımı', '%', 50.0, 99.9, 'high', 85.0, 95.0, 1, '%'),
    ('mem_available', 'RAM (boş)', '%', 1.0, 50.0, 'low', 15.0, 8.0, 1, '%'),
    ('swap', 'Takas kullanımı', '%', 5.0, 100.0, 'high', 60.0, 85.0, 1, '%'),
    ('load1', 'Yük (1 dakika)', '', 0.1, 256.0, 'high', 4.0, 8.0, 1, ''),
    ('api_5xx', 'API hata (5 dakikada 5xx)', 'adet', 1.0, 10000.0, 'high', 5, 20, 1, 'adet'),
    ('latency', 'API gecikme (p95)', 'sn', 0.1, 60.0, 'high', 1.5, 3.0, 1, 'sn'),
    ('job_stuck', 'Takılan iş', 'sn', 60.0, 86400.0, 'high', 600, 1800, 60, 'dk'),
    ('job_failure', 'İş hatası (15 dakikada)', 'adet', 1.0, 1000.0, 'high', 3, 5, 1, 'adet'),
    ('tls', 'SSL kalan gün', 'gün', 1.0, 90.0, 'low', 14, 7, 1, 'gün'),
    ('ca', 'Yerel CA kalan gün', 'gün', 1.0, 365.0, 'low', 30, 7, 1, 'gün'),
    ('backup', 'Yedek yaşı', 'sn', 3600.0, 30 * 86400.0, 'high', 26 * 3600, 50 * 3600, 3600, 'saat'),
)
THRESHOLD_BY_PREFIX = {row[0]: row for row in THRESHOLD_SPEC}
THRESHOLD_DEFAULTS = {}
for _row in THRESHOLD_SPEC:
    THRESHOLD_DEFAULTS[_row[0] + '_warn'] = _row[6]
    THRESHOLD_DEFAULTS[_row[0] + '_crit'] = _row[7]


def threshold_error(key, value):
    """Turkish error for one key/value, or None when it is acceptable."""
    prefix, _, level = str(key).rpartition('_')
    spec = THRESHOLD_BY_PREFIX.get(prefix)
    if spec is None or level not in ('warn', 'crit'):
        return 'Bilinmeyen eşik: ' + str(key)[:40]
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return spec[1] + ': sayı olmalı'
    if not spec[3] <= float(value) <= spec[4]:
        factor = spec[8]
        return '%s: %s ile %s %s arasında olmalı' % (
            spec[1], format(spec[3] / factor, 'g'), format(spec[4] / factor, 'g'), spec[9])
    return None


def threshold_order_errors(values):
    """Turkish errors for pairs whose warning/critical order is broken."""
    errors = []
    for prefix, label, _, _, _, direction, *_ in THRESHOLD_SPEC:
        warn, crit = float(values[prefix + '_warn']), float(values[prefix + '_crit'])
        if direction == 'high' and not warn < crit:
            errors.append(label + ': uyarı eşiği kritik eşikten küçük olmalı')
        elif direction == 'low' and not warn > crit:
            errors.append(label + ': uyarı eşiği kritik eşikten büyük olmalı (düşük değer kötüdür)')
    return errors


def threshold_state(rows):
    """GET payload from metric_thresholds rows (invalid rows count as default)."""
    overrides = {}
    updated = None
    for row in rows:
        if row['key'] in THRESHOLD_DEFAULTS and threshold_error(row['key'], row['value']) is None:
            overrides[row['key']] = float(row['value'])
            if updated is None or row['updated_at'] > updated['updated_at']:
                updated = row
    values = dict(THRESHOLD_DEFAULTS, **overrides)
    if threshold_order_errors(values):
        # Same rule as the exporter: a broken pair falls back to defaults.
        for prefix in THRESHOLD_BY_PREFIX:
            pair = {k: values[k] for k in (prefix + '_warn', prefix + '_crit')}
            probe = dict(THRESHOLD_DEFAULTS, **pair)
            if threshold_order_errors(probe):
                for key in pair:
                    values[key] = THRESHOLD_DEFAULTS[key]
                    overrides.pop(key, None)
    groups = []
    for prefix, label, unit, low, high, direction, _, _, factor, ui_unit in THRESHOLD_SPEC:
        groups.append({
            'key': prefix, 'label': label, 'unit': unit, 'min': low, 'max': high,
            'direction': direction, 'factor': factor, 'display_unit': ui_unit,
            'warn': {'key': prefix + '_warn', 'default': THRESHOLD_DEFAULTS[prefix + '_warn'],
                     'value': values[prefix + '_warn'], 'overridden': prefix + '_warn' in overrides},
            'crit': {'key': prefix + '_crit', 'default': THRESHOLD_DEFAULTS[prefix + '_crit'],
                     'value': values[prefix + '_crit'], 'overridden': prefix + '_crit' in overrides},
        })
    return {'groups': groups, 'values': values, 'overrides': overrides,
            'updated_at': _utc(updated['updated_at']) if updated else None}


def _history(db, keys, start, end, points):
    """PG history inside a savepoint: a missing table must not break a page."""
    import metrics_history
    try:
        with db.transaction():
            return metrics_history.history(db, keys, start, end, points)
    except Exception:
        return {}


def apply_group_history(db, groups, range_name, now):
    """30d: points from PG (site groups only). 24h/7d: fill site groups whose
    in-memory series starts late (exporter restart) with older PG buckets."""
    import metrics_history as mh
    window = mh.RANGE_SECONDS[range_name]
    start = now - window
    sites = [g for g in groups if g.get('category') == 'site' and mh.SITE_GROUP.match(str(g.get('key')))]
    if range_name == '30d':
        hist = _history(db, [p + ':' + g['key'] for g in sites for _, p, _ in mh.GROUP_FIELDS],
                        start, now, mh.HISTORY_POINTS)
        site_ids = {id(g) for g in sites}
        for group in groups:
            for _, prefix, field in mh.GROUP_FIELDS:
                group[field] = hist.get(prefix + ':' + group['key'], []) if id(group) in site_ids else []
        return bool(hist)
    if range_name not in ('24h', '7d'):
        return False
    late = [g for g in sites if mh.needs_history(g.get('memory_points'), start, window)]
    if not late:
        return False
    hist = _history(db, [p + ':' + g['key'] for g in late for _, p, _ in mh.GROUP_FIELDS],
                    start, now, DS_HISTORY_POINTS)
    for group in late:
        for _, prefix, field in mh.GROUP_FIELDS:
            older = hist.get(prefix + ':' + group['key'])
            if older:
                group[field] = mh.merge_points(group.get(field), older, start)
    return bool(hist)


DS_HISTORY_POINTS = 60

# Customer/reseller scope over sites (same owner rule as site_alerts_api).
SCOPED_SITES = """
SELECT s.id::text AS id, s.domain, s.kind,
       coalesce(p.memory_max_mb, s.ram_mb) AS ram_mb,
       sub.id::text AS subscription_id, pd.hostname AS primary_domain
  FROM sites s
  LEFT JOIN site_php_settings p ON p.site_id = s.id
  LEFT JOIN subscriptions sub ON sub.id::text = s.subscription_id::text AND sub.deleted_at IS NULL
  LEFT JOIN domains pd ON pd.id = sub.primary_domain_id
  LEFT JOIN users ou ON ou.id = coalesce(sub.owner_user_id, s.owner_id)
 WHERE """


def site_scope_sql(user):
    if user['role'] == 'superadmin':
        return 'TRUE', ()
    if user['role'] == 'reseller':
        return ('(sub.reseller_id = %s OR ou.reseller_id = %s'
                ' OR coalesce(sub.owner_user_id, s.owner_id) = %s)', (user['id'],) * 3)
    return 'coalesce(sub.owner_user_id, s.owner_id) = %s', (user['id'],)


def build_customer_resources(report, sites, range_name):
    """Only the caller's own sites: no host, no services, no other tenant."""
    by_prefix = {str(site['id']).replace('-', '')[:18]: site for site in sites}
    measured = {}
    for group in (report or {}).get('groups') or []:
        key = str(group.get('key') or '')
        if group.get('category') == 'site' and key.startswith('site:') and key[5:] in by_prefix:
            measured[key[5:]] = group
    subs = {}
    for prefix, site in by_prefix.items():
        group = measured.get(prefix) or {}
        entry = {'site_id': site['id'], 'label': site['domain'], 'kind': site.get('kind'),
                 'runtime': group.get('runtime'), 'measured': bool(group),
                 'memory_bytes': group.get('memory_bytes'), 'swap_bytes': group.get('swap_bytes'),
                 'cpu_percent': group.get('cpu_percent'), 'ram_limit_mb': site.get('ram_mb'),
                 'memory_points': group.get('memory_points') or [],
                 'cpu_points': group.get('cpu_points') or []}
        sub_id = site.get('subscription_id') or 'none'
        sub = subs.setdefault(sub_id, {'id': site.get('subscription_id'),
                                       'label': site.get('primary_domain') or site['domain'],
                                       'sites': []})
        sub['sites'].append(entry)
    rows = []
    for sub in subs.values():
        members = sorted(sub['sites'], key=lambda m: -(m['memory_bytes'] or 0))
        cpu = [m['cpu_percent'] for m in members if m['cpu_percent'] is not None]
        limits = [m['ram_limit_mb'] for m in members if m['ram_limit_mb']]
        rows.append(dict(sub, sites=members, site_count=len(members),
                         memory_bytes=sum(m['memory_bytes'] or 0 for m in members),
                         swap_bytes=sum(m['swap_bytes'] or 0 for m in members),
                         cpu_percent=round(sum(cpu), 2) if cpu else None,
                         ram_limit_mb=sum(limits) if limits else None,
                         memory_points=_sum_points([m['memory_points'] for m in members]),
                         cpu_points=_sum_points([m['cpu_points'] for m in members])))
    rows.sort(key=lambda row: (-row['memory_bytes'], row['label']))
    ok = bool(report) and report.get('status') == 'ok'
    return {'status': 'ok' if ok else 'unavailable', 'range': range_name,
            'collected_at': report.get('collected_at') if ok else None,
            'cpus': report.get('cpus') if ok else None,
            'subscriptions': rows,
            'totals': {'memory_bytes': sum(r['memory_bytes'] for r in rows),
                       'swap_bytes': sum(r['swap_bytes'] for r in rows),
                       'cpu_percent': round(sum(r['cpu_percent'] or 0 for r in rows), 2),
                       'ram_limit_mb': sum(r['ram_limit_mb'] or 0 for r in rows) or None,
                       'site_count': sum(r['site_count'] for r in rows)}}


class ThresholdsIn(BaseModel):
    """Partial update in storage units (backup ages in seconds)."""
    model_config = ConfigDict(extra='forbid')
    values: dict[str, StrictInt | StrictFloat]


def _percentile(values, quantile):
    if not values:
        return 0.0
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, max(0, int(math.ceil(quantile * len(ordered)))) - 1)], 4)


def install_monitoring(app, connect, authenticate, superadmin, exporter_url=None,
                       fetch=None, clock=time.monotonic, post=None,
                       test_throttle=TEST_WEBHOOK_THROTTLE, wall=time.time):
    """Register routes and the loopback app-counter endpoint."""
    exporter = (exporter_url or DEFAULT_EXPORTER).rstrip('/')
    fetch = fetch or fetch_summary
    post = post or post_json
    started = clock()
    last_test = {'at': -1e9}
    counters = {'2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0}
    events = deque(maxlen=10000)
    latencies = deque(maxlen=LATENCY_SAMPLES)

    @app.middleware('http')
    async def internal_counters(request: Request, call_next):
        if request.url.path.startswith('/internal/'):
            return await call_next(request)
        begin = clock()
        response = await call_next(request)
        finished = clock()
        status_class = str(response.status_code // 100) + 'xx'
        counters[status_class] = counters.get(status_class, 0) + 1
        events.append((finished, status_class))
        latencies.append((finished, max(0.0, finished - begin)))
        return response

    @app.get('/internal/metrics.json', include_in_schema=False)
    def internal_metrics(request: Request):
        # Loopback only: the exporter polls this, the browser never sees it.
        if request.client.host not in ('127.0.0.1', '::1'):
            raise HTTPException(404, 'Not found')
        now = clock()
        while events and now - events[0][0] > WINDOW_SECONDS:
            events.popleft()
        while latencies and now - latencies[0][0] > LATENCY_WINDOW_SECONDS:
            latencies.popleft()
        window = {'2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0}
        for _, status_class in events:
            window[status_class] = window.get(status_class, 0) + 1
        samples = [value for _, value in latencies]
        return {
            'window_seconds': WINDOW_SECONDS,
            'counters': window,
            'totals': dict(counters),
            'latency': {'p50': _percentile(samples, .50),
                        'p95': _percentile(samples, .95),
                        'p99': _percentile(samples, .99),
                        'max': round(max(samples), 4) if samples else 0.0,
                        'samples': len(samples),
                        'window_seconds': LATENCY_WINDOW_SECONDS},
            'uptime_seconds': round(clock() - started, 1),
        }

    def alert_rows(db, status='open', limit=ALERT_LIMIT):
        where = "a.status <> 'resolved'" if status == 'open' else 'true'
        rows = db.execute(
            'SELECT a.*,s.domain FROM alerts a LEFT JOIN sites s ON s.id=a.site_id '
            'WHERE ' + where + ' ORDER BY a.opened_at DESC LIMIT %s', (limit,)).fetchall()
        return [_alert(row) for row in rows]

    @app.get('/admin/health/overview')
    def health_overview(user=Depends(authenticate)):
        superadmin(user)
        summary = fetch(exporter + '/summary?range=1h', EXPORT_TIMEOUT)
        with connect() as db:
            alerts = alert_rows(db, 'open')
            totals = db.execute(
                "SELECT count(*) FILTER (WHERE status <> 'resolved') AS open,"
                " count(*) FILTER (WHERE status <> 'resolved' AND severity='critical') AS critical,"
                " count(*) FILTER (WHERE status <> 'resolved' AND severity='warning') AS warning,"
                " count(*) FILTER (WHERE status='acknowledged') AS acknowledged"
                " FROM alerts").fetchone()
            sites = db.execute(
                "SELECT s.id,s.domain,s.kind,s.state,"
                " (SELECT count(*) FROM alerts a WHERE a.site_id=s.id AND a.status<>'resolved') AS open_alerts"
                " FROM sites s ORDER BY s.domain").fetchall()
        counts = {key: int(totals[key] or 0) for key in ('open', 'critical', 'warning', 'acknowledged')}
        status = 'healthy' if not counts['open'] else 'critical' if counts['critical'] else 'attention'
        if summary is None:
            status = 'degraded'
        return {
            'status': status,
            'generated_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
            'exporter': 'up' if summary is not None else 'down',
            'counts': counts,
            'series': (summary or {}).get('series', []),
            'exporter_alerts': (summary or {}).get('alerts', []),
            'alerts': alerts,
            'sites': [dict(row) for row in sites],
        }

    @app.get('/admin/alerts')
    def list_alerts(status: str = Query('open', pattern='^(open|all)$'),
                    limit: int = Query(ALERT_LIMIT, ge=1, le=ALERT_LIMIT),
                    user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            rows = alert_rows(db, status, limit)
            totals = db.execute(
                "SELECT count(*) FILTER (WHERE status <> 'resolved') AS open,"
                " count(*) FILTER (WHERE status='acknowledged') AS acknowledged,"
                " count(*) FILTER (WHERE status='resolved') AS resolved FROM alerts").fetchone()
        return {'alerts': rows,
                'counts': {key: int(totals[key] or 0) for key in ('open', 'acknowledged', 'resolved')}}

    @app.post('/admin/alerts/test-webhook')
    def test_webhook(user=Depends(authenticate)):
        """One synchronous delivery through the configured webhook.

        The exporter owns the config, so the API only proxies a loopback call;
        the response carries the outcome, never the URL, headers or secret.
        """
        superadmin(user)
        now = clock()
        if test_throttle and now - last_test['at'] < test_throttle:
            raise HTTPException(429, 'Test send is rate limited')
        last_test['at'] = now
        result = post(exporter + '/internal/test-webhook', TEST_WEBHOOK_TIMEOUT, b'{}')
        if result is None:
            raise HTTPException(503, 'Monitoring exporter is not reachable')
        error = result.get('error')
        if error is not None and (not isinstance(error, str) or not SAFE_ERROR.match(error)):
            error = 'unknown'
        return {'ok': bool(result.get('ok')),
                'status': result.get('status') if isinstance(result.get('status'), int) else None,
                'attempts': int(result.get('attempts') or 0),
                'error': error or None,
                'target': 'webhook'}

    @app.post('/admin/alerts/{alert_id}/ack')
    def acknowledge_alert(alert_id: UUID, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            row = db.execute('SELECT * FROM alerts WHERE id=%s', (str(alert_id),)).fetchone()
            if not row:
                raise HTTPException(404, 'Alert not found')
            if row['status'] == 'resolved':
                raise HTTPException(409, 'Alert already resolved')
            # Idempotent: a second ack does not add a duplicate audit row.
            updated = db.execute(
                "UPDATE alerts SET status='acknowledged', acked_at=now(), acked_by=%s"
                " WHERE id=%s AND status='open' RETURNING *", (user.get('id'), str(alert_id))).fetchone()
            if updated:
                db.execute('INSERT INTO alert_ack(alert_id,user_id) VALUES(%s,%s)',
                           (str(alert_id), user.get('id')))
            current = db.execute('SELECT * FROM alerts WHERE id=%s', (str(alert_id),)).fetchone()
        return _alert(current)

    @app.get('/admin/resources')
    def resource_usage(range: str = Query('1h', pattern='^(1h|24h|7d|30d)$'),
                       user=Depends(authenticate)):
        superadmin(user)
        # 30d: the current snapshot from the exporter, trends from PG history.
        live_range = '1h' if range == '30d' else range
        report = fetch(exporter + '/resources?range=' + live_range, EXPORT_TIMEOUT)
        if not report or report.get('status') != 'ok':
            return {'status': 'unavailable', 'range': range, 'groups': [],
                    'subscriptions': [], 'host': {}}
        report = dict(report, groups=[dict(g) for g in report.get('groups') or []])
        with connect() as db:
            history_used = apply_group_history(db, report['groups'], range, wall())
            sites = db.execute(
                "SELECT s.id::text AS id,s.domain,s.kind,s.subscription_id::text AS subscription_id,"
                " s.ram_mb FROM sites s").fetchall()
            subscriptions = db.execute(
                "SELECT sub.id::text AS id,sub.status,pd.hostname AS primary_domain,"
                " u.username AS owner_username,u.contact_name,u.company"
                " FROM subscriptions sub LEFT JOIN domains pd ON pd.id=sub.primary_domain_id"
                " LEFT JOIN users u ON u.id=sub.owner_user_id"
                " WHERE sub.deleted_at IS NULL").fetchall()
        result = build_resource_report(report, [dict(row) for row in sites],
                                       [dict(row) for row in subscriptions], range)
        result['history'] = history_used
        return result

    @app.get('/resources')
    def scoped_resources(range: str = Query('1h', pattern='^(1h|24h|7d|30d)$'),
                         user=Depends(authenticate)):
        """Customer/reseller view: RAM/CPU of the caller's own sites only."""
        if user['role'] not in ('superadmin', 'reseller', 'customer'):
            raise HTTPException(403, 'Not allowed')
        live_range = '1h' if range == '30d' else range
        report = fetch(exporter + '/resources?range=' + live_range, EXPORT_TIMEOUT)
        where, params = site_scope_sql(user)
        with connect() as db:
            sites = [dict(row) for row in db.execute(
                SCOPED_SITES + where + ' ORDER BY s.domain', params).fetchall()]
            groups = []
            if report and report.get('status') == 'ok':
                # Drop every group that is not one of the caller's sites
                # before anything else touches it (services, other tenants).
                prefixes = {'site:' + str(site['id']).replace('-', '')[:18] for site in sites}
                groups = [dict(g) for g in report.get('groups') or []
                          if g.get('category') == 'site' and g.get('key') in prefixes]
                apply_group_history(db, groups, range, wall())
        safe = dict(report or {}, groups=groups) if report else None
        return build_customer_resources(safe, sites, range)

    @app.get('/admin/metrics/live')
    def metrics_live(since: float = Query(0, ge=0), user=Depends(authenticate)):
        """3-second host samples for the live dashboard charts."""
        superadmin(user)
        live = fetch(exporter + '/live?since=' + format(since, '.3f'), EXPORT_TIMEOUT)
        if live is None:
            return {'exporter': 'down', 'interval': 3, 'points': []}
        return {'exporter': 'up', 'interval': live.get('interval', 3),
                'points': live.get('points', [])[-120:]}

    @app.get('/admin/metrics/summary')
    def metrics_summary(range: str = Query('1h', pattern='^(1h|24h|7d|30d)$'),
                        user=Depends(authenticate)):
        superadmin(user)
        import metrics_history as mh
        seconds = mh.RANGE_SECONDS[range]
        now = wall()
        start = now - seconds
        host_keys = ['host:' + short for short in mh.HOST_SERIES]
        if range == '30d':
            # Served from PG history only; alerts still come from the exporter.
            summary = fetch(exporter + '/summary?range=1h', EXPORT_TIMEOUT)
            with connect() as db:
                hist = _history(db, host_keys, start, now, mh.HISTORY_POINTS)
            return {'exporter': 'up' if summary is not None else 'down',
                    'status': (summary or {}).get('status', 'degraded'),
                    'range': range, 'window_seconds': seconds, 'source': 'history',
                    'series': mh.host_series(hist), 'alerts': (summary or {}).get('alerts', []),
                    'generated_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')}
        summary = fetch(exporter + '/summary?range=' + range, EXPORT_TIMEOUT)
        if summary is None:
            series = []
            if range != '1h':
                with connect() as db:
                    series = mh.host_series(_history(db, host_keys, start, now, DS_HISTORY_POINTS))
            return {'exporter': 'down', 'status': 'degraded', 'range': range,
                    'series': series, 'alerts': [], 'generated_at': None,
                    'source': 'history' if series else None}
        summary = dict(summary)
        summary['exporter'] = 'up'
        summary['range'] = range
        summary['window_seconds'] = seconds
        summary['source'] = 'exporter'
        if range != '1h':
            # Exporter restarted (or a series is new): fill the missing start
            # of the window from PG so graphs survive restarts.
            late = [short for short, (name, labels) in mh.HOST_SERIES.items()
                    if not any(item.get('name') == name and (item.get('labels') or {}) == labels
                               and not mh.needs_history(item.get('points'), start, seconds)
                               for item in summary.get('series') or [])]
            if late:
                with connect() as db:
                    hist = _history(db, ['host:' + short for short in late], start, now,
                                    DS_HISTORY_POINTS)
                if hist:
                    summary['series'] = mh.merge_summary_series(summary.get('series'), hist, start)
                    summary['source'] = 'exporter+history'
        return summary

    def threshold_rows(db):
        try:
            with db.transaction():
                return db.execute('SELECT key, value, updated_by, updated_at'
                                  ' FROM metric_thresholds').fetchall()
        except Exception:
            return []

    def audit(db, request, event, user, meta):
        try:
            from auth_2fa import record
            with db.transaction():
                record(db, request, event, user=user, meta=meta)
        except Exception:  # noqa: BLE001 - audit must not break the write
            pass

    @app.get('/admin/monitoring/thresholds')
    def get_thresholds(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            return threshold_state(threshold_rows(db))

    @app.put('/admin/monitoring/thresholds')
    def put_thresholds(body: ThresholdsIn, request: Request, user=Depends(authenticate)):
        superadmin(user)
        if not body.values:
            raise HTTPException(422, 'Değiştirilecek eşik yok')
        errors = [error for error in (threshold_error(key, value)
                                      for key, value in body.values.items()) if error]
        if errors:
            raise HTTPException(422, '; '.join(errors))
        with connect() as db:
            db.execute('SELECT pg_advisory_xact_lock(74182061)')
            current = threshold_state(threshold_rows(db))
            values = dict(current['values'], **{k: float(v) for k, v in body.values.items()})
            order = threshold_order_errors(values)
            if order:
                raise HTTPException(422, '; '.join(order))
            changes = {}
            for key, value in sorted(body.values.items()):
                value = float(value)
                if value != current['values'][key]:
                    changes[key] = [current['values'][key], value]
                if value == float(THRESHOLD_DEFAULTS[key]):
                    db.execute('DELETE FROM metric_thresholds WHERE key=%s', (key,))
                else:
                    db.execute(
                        'INSERT INTO metric_thresholds(key,value,updated_by,updated_at)'
                        ' VALUES(%s,%s,%s,now()) ON CONFLICT (key) DO UPDATE'
                        ' SET value=EXCLUDED.value, updated_by=EXCLUDED.updated_by,'
                        ' updated_at=now()', (key, value, user.get('id')))
            if changes:
                audit(db, request, 'monitoring_thresholds_updated', user, {'changes': changes})
            return threshold_state(threshold_rows(db))

    @app.post('/admin/monitoring/thresholds/reset')
    def reset_thresholds(request: Request, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            removed = db.execute('DELETE FROM metric_thresholds RETURNING key').fetchall()
            if removed:
                audit(db, request, 'monitoring_thresholds_reset', user,
                      {'keys': sorted(row['key'] for row in removed)})
            return threshold_state([])
