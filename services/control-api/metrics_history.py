"""Persistent metric history for 30-day graphs (migration 062, 2026-12-16).

The exporter keeps at most seven days in memory and starts empty after a
restart. A 5-minute timer (cloudpanel-metrics-history.timer, user controlapi)
runs this file with ``--once``: it reads the exporter's current values over
loopback (/summary and /resources), writes one row per series into the
current 5-minute bucket and deletes rows older than 31 days. The API reads the
same table for range=30d and to fill the gap when the exporter holds less
than the requested 24h/7d window.

Keys: ``host:<name>`` (see HOST_SERIES), ``mem:site:<hex18>`` and
``cpu:site:<hex18>`` (per-site resource groups of the root collector).
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone

BUCKET_SECONDS = 300
RETENTION_DAYS = 31
HISTORY_POINTS = 90          # 30 d -> 8 h buckets
MAX_POINTS = 120
EXPORTER = 'http://127.0.0.1:18081'
FETCH_TIMEOUT = 5
RANGE_SECONDS = {'1h': 3600, '24h': 86400, '7d': 604800, '30d': 30 * 86400}
# short name -> (exporter series name, labels)
HOST_SERIES = {
    'cpu': ('host_cpu_percent', {'core': 'all'}),
    'mem': ('host_mem_used_percent', {}),
    'load1': ('host_load1', {}),
    'disk': ('host_disk_used_percent', {'mount': '/'}),
    'swap': ('host_swap_used_percent', {}),
    'net_rx': ('host_net_receive_bytes_per_second', {'iface': 'all'}),
    'net_tx': ('host_net_transmit_bytes_per_second', {'iface': 'all'}),
}
SITE_GROUP = re.compile(r'^site:[0-9a-f]{18}$')
GROUP_FIELDS = (('memory_bytes', 'mem', 'memory_points'), ('cpu_percent', 'cpu', 'cpu_points'))


def _number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    if value != value or value in (float('inf'), float('-inf')):
        return None
    return value


def bucket(now):
    """Start of the 5-minute bucket (epoch seconds)."""
    return int(now // BUCKET_SECONDS) * BUCKET_SECONDS


def rows_from(summary, resources):
    """Sorted [(key, value)] from the exporter payloads; tolerant of gaps."""
    rows = {}
    for item in (summary or {}).get('series') or []:
        if not isinstance(item, dict):
            continue
        for short, (name, labels) in HOST_SERIES.items():
            if item.get('name') == name and (item.get('labels') or {}) == labels:
                value = _number(item.get('last'))
                if value is not None:
                    rows['host:' + short] = value
    if isinstance(resources, dict) and resources.get('status') == 'ok':
        for group in resources.get('groups') or []:
            if not isinstance(group, dict) or group.get('category') != 'site':
                continue
            key = str(group.get('key') or '')
            if not SITE_GROUP.match(key):
                continue
            for field, prefix, _ in GROUP_FIELDS:
                value = _number(group.get(field))
                if value is not None:
                    rows[prefix + ':' + key] = value
    return sorted(rows.items())


def write_sample(db, rows, now):
    """Upsert into the current bucket: a rerun overwrites, never duplicates."""
    if not rows:
        return 0
    ts = datetime.fromtimestamp(bucket(now), timezone.utc)
    with db.cursor() as cursor:
        cursor.executemany(
            'INSERT INTO metric_history(key,ts,value) VALUES(%s,%s,%s)'
            ' ON CONFLICT (key,ts) DO UPDATE SET value=EXCLUDED.value',
            [(key, ts, value) for key, value in rows])
    return len(rows)


def prune(db, now, days=RETENTION_DAYS):
    cutoff = datetime.fromtimestamp(now, timezone.utc) - timedelta(days=days)
    return db.execute('DELETE FROM metric_history WHERE ts < %s', (cutoff,)).rowcount


def history(db, keys, start, end, points=HISTORY_POINTS):
    """{key: [[ts, avg], ...]} averaged into about `points` buckets."""
    keys = sorted(set(keys))
    if not keys:
        return {}
    width = max(BUCKET_SECONDS, int((end - start) // max(1, points)))
    rows = db.execute(
        'SELECT key, (floor(extract(epoch FROM ts) / %s) * %s)::bigint AS b,'
        ' avg(value)::float8 AS v FROM metric_history'
        ' WHERE key = ANY(%s) AND ts >= to_timestamp(%s) AND ts <= to_timestamp(%s)'
        ' GROUP BY key, b ORDER BY key, b',
        (width, width, keys, float(start), float(end))).fetchall()
    out = {}
    for row in rows:
        out.setdefault(row['key'], []).append([int(row['b']), round(float(row['v']), 4)])
    return out


def downsample(points, limit=MAX_POINTS):
    if len(points) <= limit:
        return points
    step = len(points) / limit
    return [points[min(len(points) - 1, int(index * step))] for index in range(limit)]


def needs_history(points, start, window):
    """True when the in-memory series starts clearly after the window start
    (exporter restarted, or the series is new)."""
    if not points:
        return True
    return float(points[0][0]) > start + window * 0.1


def merge_points(live, older, start):
    """Older PG buckets before the first live point, then the live points."""
    live = [list(point) for point in live or []]
    cut = float(live[0][0]) if live else float('inf')
    head = [list(point) for point in older or [] if start <= point[0] < cut]
    return downsample(head + live)


def series_entry(name, labels, points):
    values = [float(point[1]) for point in points]
    return {'name': name, 'labels': dict(labels), 'points': points,
            'min': round(min(values), 4), 'max': round(max(values), 4),
            'last': round(values[-1], 4)}


def host_series(hist):
    """Exporter-shaped summary series from {host:<short>: points}."""
    output = []
    for short, (name, labels) in HOST_SERIES.items():
        points = hist.get('host:' + short) or []
        if points:
            output.append(series_entry(name, labels, points))
    return output


def merge_summary_series(series, hist, start):
    """Fill exporter summary series that start late with PG history."""
    merged = []
    seen = set()
    for item in series or []:
        item = dict(item)
        for short, (name, labels) in HOST_SERIES.items():
            if item.get('name') == name and (item.get('labels') or {}) == labels:
                older = hist.get('host:' + short)
                seen.add(short)
                if older:
                    points = merge_points(item.get('points'), older, start)
                    if points:
                        item = series_entry(name, labels, points)
        merged.append(item)
    for short, (name, labels) in HOST_SERIES.items():
        points = hist.get('host:' + short)
        if short not in seen and points:
            merged.append(series_entry(name, labels, downsample(points)))
    return merged


def fetch_json(url, timeout=FETCH_TIMEOUT, opener=urllib.request.urlopen):
    try:
        with opener(url, timeout=timeout) as response:
            payload = json.loads(response.read(8 * 1024 * 1024))
        return payload if isinstance(payload, dict) else None
    except Exception:
        return None


def run_once(db, fetch=fetch_json, exporter=EXPORTER, now=None):
    """One sampler pass. Returns {'written': n, 'pruned': n}."""
    now = time.time() if now is None else now
    summary = fetch(exporter + '/summary?range=1h')
    resources = fetch(exporter + '/resources?range=1h')
    rows = rows_from(summary, resources)
    written = write_sample(db, rows, now)
    pruned = prune(db, now)
    return {'written': written, 'pruned': pruned}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv != ['--once']:
        print('usage: metrics_history.py --once', file=sys.stderr)
        return 2
    from database import connect
    with connect() as db:
        result = run_once(db)
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    sys.exit(main())
