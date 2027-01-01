"""PostgreSQL round trips for thresholds (061), history (062) and the scoped
customer resource view. Self-skip without CONTROL_TEST_DATABASE_URL."""
import time
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

import metrics_history as mh
from app import create_app
from database import connect
from test_db_api import insert_site
from test_identity import auth  # noqa: F401  (fixture)


def hexid(site_id):
    return site_id.replace('-', '')[:18]


def monitor(dsn, payloads):
    def fetch(url, timeout):
        for marker, payload in payloads.items():
            if marker in url:
                return payload
        return None
    return TestClient(create_app(dsn=dsn, runner=lambda *a: {'ok': True},
                                 provisioner=lambda sid: {'status': 'ready'},
                                 monitoring_fetch=fetch))


def group(site_id, memory, cpu, points=None):
    points = points or [[time.time() - 60, memory], [time.time(), memory]]
    return {'key': 'site:' + hexid(site_id), 'category': 'site', 'label': 'x', 'runtime': 'php-fpm',
            'memory_bytes': memory, 'swap_bytes': 0, 'cpu_percent': cpu,
            'memory_points': points, 'cpu_points': points}


def test_threshold_api_roundtrip_audit_and_reset(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    reseller = user('thr-reseller', 'reseller')
    assert client.put('/resellers/' + reseller['id'] + '/quota', headers=admin,
                      json={'max_customers': 2, 'max_sites': 2, 'ram_mb': 256,
                            'cpu_millis': 500}).status_code == 200
    user('thr-customer', 'customer', reseller['id'])
    with monitor(dsn, {}) as api:
        assert api.get('/admin/monitoring/thresholds', headers=login('thr-customer')).status_code == 403
        body = api.get('/admin/monitoring/thresholds', headers=admin).json()
        assert body['values']['backup_warn'] == 26 * 3600 and body['overrides'] == {}
        assert api.put('/admin/monitoring/thresholds', headers=admin,
                       json={'values': {'mem_available_warn': 5}}).status_code == 422   # 5 < crit 8
        assert api.put('/admin/monitoring/thresholds', headers=admin,
                       json={'values': {'load1_crit': 1000}}).status_code == 422
        done = api.put('/admin/monitoring/thresholds', headers=admin,
                       json={'values': {'load1_warn': 3, 'load1_crit': 6, 'backup_warn': 30 * 3600}})
        assert done.status_code == 200, done.text
        with connect(dsn) as db:
            rows = {r['key']: r['value'] for r in db.execute('SELECT key,value FROM metric_thresholds')}
            assert rows == {'load1_warn': 3.0, 'load1_crit': 6.0, 'backup_warn': 108000.0}
            event = db.execute("SELECT meta FROM auth_events WHERE type='monitoring_thresholds_updated'"
                               ' ORDER BY id DESC LIMIT 1').fetchone()
            assert event and 'load1_warn' in event['meta']['changes']
        assert api.get('/admin/monitoring/thresholds', headers=admin).json()['values']['load1_crit'] == 6.0
        assert api.post('/admin/monitoring/thresholds/reset', headers=admin).json()['overrides'] == {}
        with connect(dsn) as db:
            assert db.execute('SELECT count(*) AS n FROM metric_thresholds').fetchone()['n'] == 0
            assert db.execute("SELECT count(*) AS n FROM auth_events"
                              " WHERE type='monitoring_thresholds_reset'").fetchone()['n'] == 1


def test_sampler_bucket_idempotency_and_pruning(pg_dsn):
    summary = {'series': [{'name': 'host_cpu_percent', 'labels': {'core': 'all'}, 'last': 10.0}]}
    resources = {'status': 'ok', 'groups': [{'key': 'site:' + 'a' * 18, 'category': 'site',
                                             'memory_bytes': 1000, 'cpu_percent': 2.0}]}
    fetch = lambda url: summary if '/summary' in url else resources  # noqa: E731
    now = mh.bucket(time.time()) + 30
    with connect(pg_dsn) as db:
        assert mh.run_once(db, fetch=fetch, now=now)['written'] == 3
        summary['series'][0]['last'] = 11.0
        mh.run_once(db, fetch=fetch, now=now + 200)                    # same bucket
        rows = db.execute("SELECT value FROM metric_history WHERE key='host:cpu'").fetchall()
        assert [r['value'] for r in rows] == [11.0]
        db.execute("INSERT INTO metric_history(key,ts,value) VALUES('host:cpu', now()-interval '32 days', 1)")
        result = mh.run_once(db, fetch=fetch, now=now + 300)
        assert result['pruned'] == 1
        assert db.execute('SELECT count(*) AS n FROM metric_history').fetchone()['n'] == 6


def test_range_30d_and_restart_fallback_from_pg(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    now = time.time()
    with connect(dsn) as db:
        for days, value in ((20, 10.0), (3, 30.0), (0.5, 40.0)):
            db.execute('INSERT INTO metric_history(key,ts,value) VALUES(%s,%s,%s)',
                       ('host:mem', datetime.now(timezone.utc) - timedelta(days=days), value))
    fresh = {'status': 'ok', 'alerts': [], 'series': [
        {'name': 'host_mem_used_percent', 'labels': {}, 'points': [[now - 120, 50.0], [now, 51.0]],
         'min': 50, 'max': 51, 'last': 51}]}
    with monitor(dsn, {'/summary': fresh}) as api:
        month = api.get('/admin/metrics/summary?range=30d', headers=admin).json()
        mem = [s for s in month['series'] if s['name'] == 'host_mem_used_percent'][0]
        assert month['source'] == 'history' and [p[1] for p in mem['points']] == [10.0, 30.0, 40.0]
        week = api.get('/admin/metrics/summary?range=7d', headers=admin).json()
        mem = [s for s in week['series'] if s['name'] == 'host_mem_used_percent'][0]
        assert week['source'] == 'exporter+history'
        assert [p[1] for p in mem['points']] == [30.0, 40.0, 50.0, 51.0]   # restart gap filled
        assert api.get('/admin/metrics/summary?range=1h', headers=admin).json()['source'] == 'exporter'


def test_customer_scope_never_leaks_other_tenants_or_services(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    r1, r2 = user('res-r1', 'reseller'), user('res-r2', 'reseller')
    for reseller in (r1, r2):
        assert client.put('/resellers/' + reseller['id'] + '/quota', headers=admin,
                          json={'max_customers': 2, 'max_sites': 2, 'ram_mb': 512,
                                'cpu_millis': 1000}).status_code == 200
    a, b = user('res-a', 'customer', r1['id']), user('res-b', 'customer', r2['id'])
    site_a = insert_site(dsn, a, 'node', 'res-a.example')
    site_b = insert_site(dsn, b, 'node', 'res-b.example')
    report = {'status': 'ok', 'collected_at': '2026-12-16T10:00:00Z', 'cpus': 2,
              'host': {'memory_total': 1 << 30},
              'groups': [group(site_a, 100.0, 1.0), group(site_b, 900.0, 9.0),
                         {'key': 'unit:MariaDB', 'category': 'database', 'label': 'MariaDB',
                          'memory_bytes': 5000.0, 'cpu_percent': 3.0}]}
    with connect(dsn) as db:
        db.execute('INSERT INTO metric_history(key,ts,value) VALUES(%s,now()-%s::interval,%s)',
                   ('mem:site:' + hexid(site_b), '5 days', 777.0))
    with monitor(dsn, {'/resources': report}) as api:
        mine = api.get('/resources?range=24h', headers=login('res-a')).json()
        text = str(mine)
        assert [s['site_id'] for sub in mine['subscriptions'] for s in sub['sites']] == [site_a]
        assert 'MariaDB' not in text and hexid(site_b) not in text and 'res-b.example' not in text
        assert 'memory_total' not in text and mine['subscriptions'][0]['sites'][0]['ram_limit_mb'] == 128
        month = api.get('/resources?range=30d', headers=login('res-a')).json()
        assert '777' not in str(month)
        reseller = api.get('/resources?range=1h', headers=login('res-r1')).json()
        assert [s['site_id'] for sub in reseller['subscriptions'] for s in sub['sites']] == [site_a]
        other = api.get('/resources?range=30d', headers=login('res-b')).json()
        points = other['subscriptions'][0]['sites'][0]['memory_points']
        assert [p[1] for p in points] == [777.0]
        everyone = api.get('/resources?range=1h', headers=admin).json()
        ids = {s['site_id'] for sub in everyone['subscriptions'] for s in sub['sites']}
        assert {site_a, site_b} <= ids and 'MariaDB' not in str(everyone)
        assert api.get('/resources', headers={}).status_code == 401
