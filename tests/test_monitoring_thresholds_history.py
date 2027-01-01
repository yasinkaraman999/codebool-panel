"""Editable thresholds, 30-day history and customer resources (2026-12-16).

DB-free: the exporter merge, the API validation helpers, the history merge
logic and the routes (with a fake connection) are tested here; the real
PostgreSQL round trips live in services/control-api/tests/
test_monitoring_history_db.py (self-skip without a test DB).
"""
import importlib.machinery
import importlib.util
import json
import re
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / 'services' / 'control-api'
sys.path.insert(0, str(API))

import metrics_history as mh  # noqa: E402
import monitoring_api  # noqa: E402


def _load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


m = _load('metrics_thr', ROOT / 'ops' / 'cloudpanel-metrics.py')
SITE_A = '0d30fdca-553b-4c75-b666-37bfc1531607'
SITE_B = '11f326c0-689b-4654-af9c-cbb19ca12f58'
HEX_A = SITE_A.replace('-', '')[:18]
HEX_B = SITE_B.replace('-', '')[:18]


# ------------------------------------------------------------ exporter merge
def test_spec_matches_exporter_defaults_and_bounds():
    for prefix, _label, _unit, low, high, direction, warn, crit, _f, _u in monitoring_api.THRESHOLD_SPEC:
        assert m.THRESHOLDS[prefix + '_warn'] == warn
        assert m.THRESHOLDS[prefix + '_crit'] == crit
        assert m.THRESHOLD_BOUNDS[prefix] == (low, high, direction)
    assert set(m.THRESHOLD_BOUNDS) == set(monitoring_api.THRESHOLD_BY_PREFIX)
    assert 'clp_backup' not in m.THRESHOLD_BOUNDS          # not panel-editable


def test_exporter_merge_applies_valid_and_ignores_invalid():
    merged = m.merge_thresholds({
        'disk_warn': 80, 'disk_crit': 90.5,            # valid pair
        'swap_warn': 'x',                               # not numeric
        'load1_warn': True,                             # bool is not a number
        'inode_warn': 10,                               # below bounds
        'latency_crit': float('nan'),                   # not finite
        'clp_backup_warn': 1,                           # not editable
        'bogus_warn': 5, 'nonsense': 1,                 # unknown
        'tls_warn': 5, 'tls_crit': 10,                  # lower-is-worse order broken
        'mem_available_warn': 20,                       # valid against default crit 8
        'backup_warn': 40 * 3600,                       # valid, crit stays 50 h
    })
    assert merged['disk_warn'] == 80 and merged['disk_crit'] == 90.5
    assert merged['swap_warn'] == m.THRESHOLDS['swap_warn']
    assert merged['load1_warn'] == m.THRESHOLDS['load1_warn']
    assert merged['inode_warn'] == m.THRESHOLDS['inode_warn']
    assert merged['latency_crit'] == m.THRESHOLDS['latency_crit']
    assert merged['clp_backup_warn'] == m.THRESHOLDS['clp_backup_warn']
    assert 'bogus_warn' not in merged and 'nonsense' not in merged
    assert (merged['tls_warn'], merged['tls_crit']) == (14, 7)
    assert merged['mem_available_warn'] == 20
    assert merged['backup_warn'] == 40 * 3600
    # an override that inverts a higher-is-worse pair falls back for both keys
    inverted = m.merge_thresholds({'disk_warn': 96})
    assert (inverted['disk_warn'], inverted['disk_crit']) == (85.0, 95.0)
    assert m.merge_thresholds(None) == m.THRESHOLDS
    assert m.merge_thresholds(['disk_warn']) == m.THRESHOLDS


def test_exporter_uses_db_overrides_for_evaluation(tmp_path):
    service = m.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path, disable_db=True,
                               disable_control_api=True, enable_alerts=False)
    assert service.thresholds == m.THRESHOLDS
    service._apply_database({'thresholds': {'disk_warn': 70, 'disk_crit': 80}}, 100.0)
    assert service.thresholds['disk_warn'] == 70
    found = m.observations_from({'host_disk_used_percent': 75.0}, thresholds=service.thresholds)
    assert [(o['rule'], o['severity'], o['threshold']) for o in found] == [('disk_used', 'warning', 70)]
    assert m.observations_from({'host_disk_used_percent': 75.0}) == []
    assert service.summary()['thresholds']['disk_crit'] == 80
    # a bad snapshot never breaks the merge
    service._apply_database({'thresholds': {'disk_warn': 'drop table'}}, 160.0)
    assert service.thresholds['disk_warn'] == 85.0


def test_snapshot_sql_reads_overrides_and_summary_honours_range(tmp_path):
    assert "FROM metric_thresholds" in m.DB_SQL and "'thresholds'" in m.DB_SQL
    service = m.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path, disable_db=True,
                               disable_control_api=True, enable_alerts=False)
    seen = []
    service.summary = lambda seconds=3600: seen.append(seconds) or {'ok': 1}
    server = m._Server.__new__(m._Server)
    server.service = service
    for name, seconds in (('1h', 3600), ('24h', 86400), ('7d', 604800), ('bad', 3600)):
        status, _, _ = server.route('/summary', 'GET', query={'range': name})
        assert status == 200
    assert seen == [3600, 86400, 604800, 3600]


# ---------------------------------------------------------- API validation
def test_api_threshold_validation_bounds_and_order():
    assert monitoring_api.threshold_error('disk_warn', 80) is None
    assert 'arasında' in monitoring_api.threshold_error('disk_warn', 10)
    assert 'saat' in monitoring_api.threshold_error('backup_warn', 60)        # UI unit in message
    assert monitoring_api.threshold_error('disk_warn', True) is not None
    assert monitoring_api.threshold_error('disk_warn', float('inf')) is not None
    assert monitoring_api.threshold_error('clp_backup_warn', 5) is not None
    values = dict(monitoring_api.THRESHOLD_DEFAULTS)
    assert monitoring_api.threshold_order_errors(values) == []
    values.update(disk_warn=95, tls_warn=7)
    errors = monitoring_api.threshold_order_errors(values)
    assert len(errors) == 2 and any('düşük değer' in e for e in errors)


def test_threshold_state_ignores_invalid_rows():
    from datetime import datetime, timezone
    at = datetime(2026, 12, 16, tzinfo=timezone.utc)
    rows = [{'key': 'disk_warn', 'value': 80.0, 'updated_by': None, 'updated_at': at},
            {'key': 'swap_warn', 'value': 1.0, 'updated_by': None, 'updated_at': at},     # out of bounds
            {'key': 'tls_warn', 'value': 5.0, 'updated_by': None, 'updated_at': at}]      # order broken
    state = monitoring_api.threshold_state(rows)
    assert state['values']['disk_warn'] == 80.0 and state['overrides'] == {'disk_warn': 80.0}
    assert state['values']['swap_warn'] == 60.0 and state['values']['tls_warn'] == 14
    backup = [g for g in state['groups'] if g['key'] == 'backup'][0]
    assert backup['factor'] == 3600 and backup['display_unit'] == 'saat'
    assert [g['key'] for g in state['groups']] == ['disk', 'inode', 'mem_available', 'swap', 'load1',
                                                   'api_5xx', 'latency', 'job_stuck', 'job_failure',
                                                   'tls', 'ca', 'backup']


# ------------------------------------------------------------ history logic
def test_sampler_rows_and_bucket():
    summary = {'series': [
        {'name': 'host_cpu_percent', 'labels': {'core': 'all'}, 'last': 12.5},
        {'name': 'host_cpu_percent', 'labels': {'core': 'cpu0'}, 'last': 99},
        {'name': 'host_mem_used_percent', 'labels': {}, 'last': 40},
        {'name': 'host_disk_used_percent', 'labels': {'mount': '/'}, 'last': 'x'},
        {'name': 'host_net_receive_bytes_per_second', 'labels': {'iface': 'all'}, 'last': 10}]}
    resources = {'status': 'ok', 'groups': [
        {'key': 'site:' + HEX_A, 'category': 'site', 'memory_bytes': 1024, 'cpu_percent': 1.5},
        {'key': 'site:' + HEX_B, 'category': 'site', 'memory_bytes': 2048, 'cpu_percent': None},
        {'key': 'unit:MariaDB', 'category': 'database', 'memory_bytes': 5, 'cpu_percent': 1},
        {'key': 'site:../../etc', 'category': 'site', 'memory_bytes': 5}]}
    rows = dict(mh.rows_from(summary, resources))
    assert rows == {'host:cpu': 12.5, 'host:mem': 40.0, 'host:net_rx': 10.0,
                    'mem:site:' + HEX_A: 1024.0, 'cpu:site:' + HEX_A: 1.5,
                    'mem:site:' + HEX_B: 2048.0}
    assert mh.rows_from(None, None) == []
    assert mh.bucket(1000) == 900 and mh.bucket(1199.9) == 900 and mh.bucket(1200) == 1200


class FakeCursor:
    def __init__(self, store):
        self.store = store

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def executemany(self, sql, rows):
        assert 'ON CONFLICT (key,ts) DO UPDATE' in sql
        for key, ts, value in rows:
            self.store[(key, ts)] = value


class HistoryDB:
    """Just enough of metric_history for the sampler: upsert + prune."""

    def __init__(self):
        self.store = {}

    def cursor(self):
        return FakeCursor(self.store)

    def execute(self, sql, params):
        assert sql.startswith('DELETE FROM metric_history WHERE ts <')
        old = [k for k in self.store if k[1] < params[0]]
        for k in old:
            del self.store[k]

        class Result:
            rowcount = len(old)
        return Result()


def test_sampler_is_idempotent_per_bucket_and_prunes():
    db = HistoryDB()
    payload = {'series': [{'name': 'host_load1', 'labels': {}, 'last': 1.0}]}
    fetch = lambda url: payload if '/summary' in url else None  # noqa: E731
    base = 1_800_000_000 - (1_800_000_000 % 300)
    assert mh.run_once(db, fetch=fetch, now=base + 10) == {'written': 1, 'pruned': 0}
    payload['series'][0]['last'] = 2.0
    mh.run_once(db, fetch=fetch, now=base + 250)          # same bucket: overwrite
    assert len(db.store) == 1 and list(db.store.values()) == [2.0]
    mh.run_once(db, fetch=fetch, now=base + 300)          # next bucket: new row
    assert len(db.store) == 2
    later = base + 32 * 86400
    assert mh.run_once(db, fetch=lambda url: None, now=later)['pruned'] == 2
    assert db.store == {}


def test_merge_points_and_needs_history():
    start, window = 0, 86400
    assert mh.needs_history([], start, window)
    assert mh.needs_history([[50000, 1]], start, window)
    assert not mh.needs_history([[600, 1]], start, window)
    merged = mh.merge_points([[50000, 5], [50060, 6]], [[0, 1], [40000, 2], [50000, 9], [-10, 0]], start)
    assert merged == [[0, 1], [40000, 2], [50000, 5], [50060, 6]]
    assert len(mh.downsample([[i, i] for i in range(500)])) == mh.MAX_POINTS
    series = mh.merge_summary_series(
        [{'name': 'host_load1', 'labels': {}, 'points': [[50000, 3]], 'min': 3, 'max': 3, 'last': 3},
         {'name': 'other', 'labels': {}, 'points': [[1, 1]]}],
        {'host:load1': [[100, 1]], 'host:cpu': [[100, 7], [400, 8]]}, start)
    by_name = {s['name']: s for s in series}
    assert by_name['host_load1']['points'] == [[100, 1], [50000, 3]]
    assert by_name['host_cpu_percent']['last'] == 8 and by_name['other']['points'] == [[1, 1]]


# --------------------------------------------- routes with a fake connection
class FakeDB:
    def __init__(self, sites=(), history=None, thresholds=()):
        self.sites = list(sites)
        self.history = history or {}
        self.thresholds = {r['key']: dict(r) for r in thresholds}
        self.sql = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    @contextmanager
    def transaction(self):
        yield

    def execute(self, sql, params=()):
        self.sql.append((sql, params))
        rows = []
        if sql.startswith('SELECT key, (floor('):
            keys, start, end = params[2], params[3], params[4]
            rows = [{'key': key, 'b': ts, 'v': value} for key in keys
                    for ts, value in self.history.get(key, []) if start <= ts <= end]
        elif 'FROM sites s' in sql and 'site_php_settings' in sql:
            rows = self.sites
        elif sql.startswith('SELECT key, value, updated_by'):
            rows = list(self.thresholds.values())
        elif sql.startswith('INSERT INTO metric_thresholds'):
            from datetime import datetime, timezone
            self.thresholds[params[0]] = {'key': params[0], 'value': params[1],
                                          'updated_by': params[2],
                                          'updated_at': datetime.now(timezone.utc)}
        elif sql.startswith('DELETE FROM metric_thresholds WHERE key'):
            self.thresholds.pop(params[0], None)
        elif sql.startswith('DELETE FROM metric_thresholds RETURNING'):
            rows = [{'key': k} for k in self.thresholds]
            self.thresholds = {}

        class Result:
            def fetchall(self_inner):
                return rows

            def fetchone(self_inner):
                return rows[0] if rows else None
        return Result()


NOW = 1_800_000_000.0


def app_for(db, fetch, role='superadmin'):
    app = FastAPI()

    def authenticate(request: Request):
        return {'id': 'u-' + role, 'role': role, 'username': role}

    def superadmin(user):
        if user['role'] != 'superadmin':
            raise HTTPException(403, 'Superadmin required')

    monitoring_api.install_monitoring(app, lambda: db, authenticate, superadmin,
                                      fetch=lambda url, timeout: fetch(url), wall=lambda: NOW)
    return TestClient(app)


def resources_report(first_ts=NOW - 600):
    points = [[first_ts, 100.0], [NOW, 200.0]]
    return {'status': 'ok', 'collected_at': '2026-12-16T10:00:00Z', 'cpus': 4,
            'host': {'memory_total': 1 << 30},
            'groups': [
                {'key': 'site:' + HEX_A, 'category': 'site', 'label': 'a', 'runtime': 'php-fpm',
                 'memory_bytes': 200.0, 'swap_bytes': 0.0, 'cpu_percent': 1.0,
                 'memory_points': points, 'cpu_points': points},
                {'key': 'site:' + HEX_B, 'category': 'site', 'label': 'b', 'memory_bytes': 900.0,
                 'swap_bytes': 0.0, 'cpu_percent': 9.0, 'memory_points': points, 'cpu_points': points},
                {'key': 'unit:MariaDB', 'category': 'database', 'label': 'MariaDB',
                 'memory_bytes': 5000.0, 'cpu_percent': 3.0, 'memory_points': points, 'cpu_points': points}]}


def test_customer_resources_only_show_own_sites():
    sites = [{'id': SITE_A, 'domain': 'a.example', 'kind': 'php', 'ram_mb': 512,
              'subscription_id': 'sub-a', 'primary_domain': 'a.example'}]
    db = FakeDB(sites=sites)
    with app_for(db, lambda url: resources_report(), role='customer') as client:
        body = client.get('/resources?range=1h').json()
    text = json.dumps(body)
    assert HEX_B not in text and 'MariaDB' not in text and 'memory_total' not in text
    assert 'services' not in body and 'host' not in body
    site = body['subscriptions'][0]['sites'][0]
    assert site['site_id'] == SITE_A and site['memory_bytes'] == 200.0 and site['ram_limit_mb'] == 512
    assert body['totals']['site_count'] == 1 and body['totals']['ram_limit_mb'] == 512
    scope_sql, params = [(s, p) for s, p in db.sql if 'FROM sites s' in s][0]
    assert 'coalesce(sub.owner_user_id, s.owner_id) = %s' in scope_sql and params == ('u-customer',)


def test_scope_sql_per_role_and_exporter_down():
    assert monitoring_api.site_scope_sql({'role': 'superadmin', 'id': 'x'}) == ('TRUE', ())
    where, params = monitoring_api.site_scope_sql({'role': 'reseller', 'id': 'r'})
    assert 'sub.reseller_id = %s' in where and 'ou.reseller_id = %s' in where and params == ('r',) * 3
    sites = [{'id': SITE_A, 'domain': 'a.example', 'kind': 'node', 'ram_mb': 256,
              'subscription_id': None, 'primary_domain': None}]
    with app_for(FakeDB(sites=sites), lambda url: None, role='customer') as client:
        body = client.get('/resources?range=30d').json()
    assert body['status'] == 'unavailable'
    assert body['subscriptions'][0]['sites'][0]['measured'] is False
    with app_for(FakeDB(), lambda url: None, role='customer') as client:
        assert client.get('/resources?range=90d').status_code == 422
        assert client.get('/admin/monitoring/thresholds').status_code == 403
        assert client.put('/admin/monitoring/thresholds', json={'values': {'disk_warn': 80}}).status_code == 403
        assert client.post('/admin/monitoring/thresholds/reset').status_code == 403


def test_summary_30d_from_history_and_restart_fallback():
    history = {'host:cpu': [[NOW - 20 * 86400, 10.0], [NOW - 86400, 20.0]],
               'host:load1': [[NOW - 80000, 0.5]]}
    db = FakeDB(history=history)
    live = {'status': 'ok', 'alerts': [{'rule': 'x'}], 'series': [
        {'name': 'host_load1', 'labels': {}, 'points': [[NOW - 300, 1.0], [NOW, 2.0]],
         'min': 1, 'max': 2, 'last': 2},
        {'name': 'host_cpu_percent', 'labels': {'core': 'all'},
         'points': [[NOW - 86000, 3.0], [NOW, 4.0]], 'min': 3, 'max': 4, 'last': 4}]}
    urls = []

    def fetch(url):
        urls.append(url)
        return live

    with app_for(db, fetch) as client:
        month = client.get('/admin/metrics/summary?range=30d').json()
        assert month['source'] == 'history' and month['alerts'] == [{'rule': 'x'}]
        cpu = [s for s in month['series'] if s['name'] == 'host_cpu_percent'][0]
        assert len(cpu['points']) == 2 and cpu['last'] == 20.0
        assert urls[-1].endswith('/summary?range=1h')
        day = client.get('/admin/metrics/summary?range=24h').json()
        assert urls[-1].endswith('/summary?range=24h')
        assert day['source'] == 'exporter+history'
        load = [s for s in day['series'] if s['name'] == 'host_load1'][0]
        assert load['points'][0] == [int(NOW - 80000), 0.5]   # older PG point first (fake DB does not bucket)
        assert load['points'][-1] == [NOW, 2.0]
        cpu = [s for s in day['series'] if s['name'] == 'host_cpu_percent'][0]
        assert cpu['points'][0] == [NOW - 86000, 3.0]       # exporter covers the window: untouched
        hour = client.get('/admin/metrics/summary?range=1h').json()
        assert hour['source'] == 'exporter'
    with app_for(db, lambda url: None) as client:
        down = client.get('/admin/metrics/summary?range=7d').json()
        assert down['exporter'] == 'down' and down['source'] == 'history' and down['series']


def test_admin_resources_30d_uses_history_and_7d_fills_restart_gap():
    hist = {'mem:site:' + HEX_A: [[NOW - 10 * 86400, 50.0], [NOW - 3600, 60.0]],
            'cpu:site:' + HEX_A: [[NOW - 10 * 86400, 0.5]],
            'mem:site:' + HEX_B: [[NOW - 5 * 86400, 70.0]]}
    db = FakeDB(history=hist)
    urls = []

    def fetch(url):
        urls.append(url)
        return resources_report()

    with app_for(db, fetch) as client:
        month = client.get('/admin/resources?range=30d').json()
        assert urls[-1].endswith('/resources?range=1h') and month['history'] is True
        unassigned = {g['key']: g for g in month['unassigned_sites']}
        assert [p[1] for p in unassigned['site:' + HEX_A]['memory_points']] == [50.0, 60.0]
        assert month['services'][0]['memory_points'] == []          # no service history kept
        week = client.get('/admin/resources?range=7d').json()
        assert urls[-1].endswith('/resources?range=7d')
        site_b = {g['key']: g for g in week['unassigned_sites']}['site:' + HEX_B]
        assert site_b['memory_points'][0][1] == 70.0 and site_b['memory_points'][-1] == [NOW, 200.0]


def test_threshold_routes_validate_store_and_reset():
    db = FakeDB()
    with app_for(db, lambda url: None) as client:
        state = client.get('/admin/monitoring/thresholds').json()
        assert state['values']['disk_warn'] == 85.0 and state['overrides'] == {}
        bad = client.put('/admin/monitoring/thresholds', json={'values': {'disk_warn': 20}})
        assert bad.status_code == 422 and 'arasında' in bad.json()['detail']
        assert client.put('/admin/monitoring/thresholds',
                          json={'values': {'disk_warn': 96}}).status_code == 422       # order
        assert client.put('/admin/monitoring/thresholds',
                          json={'values': {'tls_warn': 5}}).status_code == 422         # lower is worse
        assert client.put('/admin/monitoring/thresholds',
                          json={'values': {'disk_warn': '80'}}).status_code == 422     # strict number
        assert client.put('/admin/monitoring/thresholds',
                          json={'values': {'disk_warn': 80}, 'x': 1}).status_code == 422
        assert client.put('/admin/monitoring/thresholds', json={'values': {}}).status_code == 422
        ok = client.put('/admin/monitoring/thresholds',
                        json={'values': {'disk_warn': 80, 'backup_crit': 72 * 3600}})
        assert ok.status_code == 200, ok.text
        assert ok.json()['overrides'] == {'disk_warn': 80.0, 'backup_crit': 72 * 3600.0}
        # setting a value back to its default removes the override row
        back = client.put('/admin/monitoring/thresholds', json={'values': {'disk_warn': 85}}).json()
        assert back['overrides'] == {'backup_crit': 72 * 3600.0}
        reset = client.post('/admin/monitoring/thresholds/reset').json()
        assert reset['overrides'] == {} and db.thresholds == {}


# ------------------------------------------------------------- static wiring
def test_ui_wiring():
    static = API / 'static'
    view = (static / 'views' / 'resources.js').read_text()
    app_js = (static / 'app.js').read_text()
    assert "['30d', N_('30 gün')]" in view
    assert "/admin/metrics/summary?range=" in view and "'/resources?range='" in view
    assert "window.KatmanPages.register('usage', usagePage)" in view
    assert 'window.KatmanThresholds' in view and '/admin/monitoring/thresholds/reset' in view
    assert 'Varsayılana dön' in view and 'Eşikler' in app_js and 'data-health-thresholds' in app_js
    assert 'window.KatmanThresholds.open()' in app_js
    assert "{key:'usage',label:'Kaynak kullanımı',roles:['customer','reseller']}" in app_js
    # new code paints bars with SVG attributes, never inline styles
    added = view.split('function hostTrends', 1)[1]
    assert 'style=' not in added.split('function paint()', 1)[0]
    tail = view.split('function openThresholds', 1)[1]
    assert 'style=' not in tail and 'onclick="' not in tail
    css = (static / 'theme.css').read_text()
    for cls in ('.res-trend-grid', '.res-limit-fill', '.thr-table'):
        assert cls in css


def test_migrations_and_deploy_wiring():
    mig = API / 'migrations'
    thresholds = (mig / '061_metric_thresholds.sql').read_text()
    history = (mig / '062_metric_history.sql').read_text()
    assert 'CREATE TABLE IF NOT EXISTS metric_thresholds' in thresholds
    assert 'GRANT SELECT ON metric_thresholds TO "cloudpanel-metrics"' in thresholds
    assert 'PRIMARY KEY (key, ts)' in history and 'USING brin (ts)' in history
    assert 'VALUES (61)' in thresholds and 'VALUES (62)' in history
    deploy = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
    for needle in ("'services/control-api/metrics_history.py|/opt/cloudpanel-control/api/metrics_history.py'",
                   "'ops/systemd/cloudpanel-metrics-history.timer|/etc/systemd/system/cloudpanel-metrics-history.timer'",
                   'services/control-api/metrics_history.py services/control-api/waf_api.py',
                   'systemctl enable --now cloudpanel-metrics-history.timer',
                   'GRANT SELECT ON metric_thresholds TO "cloudpanel-metrics";',
                   'GRANT SELECT, INSERT, UPDATE, DELETE ON metric_thresholds, metric_history TO controlapi;'):
        assert needle in deploy, needle
    lines = [l for l in deploy.splitlines() if 'metrics-history' in l or 'metric_history' in l]
    assert lines and not any(l.rstrip().endswith('\\') for l in lines)
    service = (ROOT / 'ops' / 'systemd' / 'cloudpanel-metrics-history.service').read_text()
    timer = (ROOT / 'ops' / 'systemd' / 'cloudpanel-metrics-history.timer').read_text()
    assert 'User=controlapi' in service and 'metrics_history.py --once' in service
    assert 'IPAddressAllow=localhost' in service and 'Type=oneshot' in service
    assert re.search(r'^OnCalendar=\*:0/5:30$', timer, re.M)
