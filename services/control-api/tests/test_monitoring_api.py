"""Monitoring API: superadmin gates, degraded exporter, ack idempotency."""
import json

import pytest
from fastapi.testclient import TestClient

from app import create_app
from database import connect
from test_identity import auth

SUMMARY = {
    'status': 'ok', 'generated_at': '2026-11-19T00:00:00Z', 'exporter': 'up',
    'series': [{'name': 'host_cpu_percent', 'labels': {'core': 'all'},
                'points': [[1, 10], [2, 12]], 'min': 10, 'max': 12, 'last': 12}],
    'alerts': [], 'sources': {'pg': True},
}


def client_for(dsn, summary=SUMMARY, exporter='http://127.0.0.1:18081'):
    def fetch(url, timeout):
        assert url.startswith(exporter)
        assert timeout <= 2
        return summary

    return TestClient(create_app(dsn=dsn, runner=lambda *a: {'ok': True},
                                 provisioner=lambda sid: {'status': 'ready'},
                                 monitoring_fetch=fetch))


def seed_alert(dsn, fingerprint='a' * 16, status='open', severity='critical'):
    with connect(dsn) as db:
        if status == 'resolved':
            row = db.execute(
                "INSERT INTO alerts (fingerprint,rule,severity,status,scope,summary,value,threshold,resolved_at)"
                " VALUES (%s,'disk_used',%s,%s,'host','Disk doldu',95.2,95.0,now()) RETURNING id",
                (fingerprint, severity, status)).fetchone()
        else:
            row = db.execute(
                "INSERT INTO alerts (fingerprint,rule,severity,status,scope,summary,value,threshold)"
                " VALUES (%s,'disk_used',%s,%s,'host','Disk doldu',95.2,95.0) RETURNING id",
                (fingerprint, severity, status)).fetchone()
        return str(row['id'])


def test_all_monitoring_routes_reject_anonymous_and_customers(auth):
    client, admin, login, user, password, dsn = auth
    reseller = user('mon-reseller', 'reseller')
    assert client.put('/resellers/' + reseller['id'] + '/quota', headers=admin,
                      json={'max_customers': 2, 'max_sites': 2, 'ram_mb': 256,
                            'cpu_millis': 500}).status_code == 200
    user('mon-customer', 'customer', reseller['id'])
    with client_for(dsn) as monitor:
        for path in ('/admin/health/overview', '/admin/alerts', '/admin/metrics/summary'):
            assert monitor.get(path).status_code == 401
            assert monitor.get(path, headers=login('mon-customer')).status_code == 403
        assert monitor.post('/admin/alerts/00000000-0000-0000-0000-000000000001/ack').status_code == 401
        assert monitor.post('/admin/alerts/00000000-0000-0000-0000-000000000001/ack',
                            headers=login('mon-customer')).status_code == 403
        for path in ('/admin/health/overview', '/admin/alerts', '/admin/metrics/summary'):
            assert monitor.get(path, headers=admin).status_code == 200


def test_overview_merges_alerts_and_degrades_when_exporter_is_down(auth):
    client, admin, login, user, password, dsn = auth
    seed_alert(dsn)
    with client_for(dsn) as monitor:
        body = monitor.get('/admin/health/overview', headers=admin).json()
        assert body['status'] == 'critical'
        assert body['exporter'] == 'up'
        assert body['counts']['critical'] == 1
        assert body['alerts'][0]['rule'] == 'disk_used'
        assert body['series'][0]['name'] == 'host_cpu_percent'
        assert any(site['domain'] == 'php.demo.test' for site in body['sites'])
    with client_for(dsn, summary=None) as degraded:
        body = degraded.get('/admin/health/overview', headers=admin).json()
        assert body['status'] == 'degraded'
        assert body['exporter'] == 'down'
        assert body['alerts'][0]['rule'] == 'disk_used'
        summary = degraded.get('/admin/metrics/summary', headers=admin)
        assert summary.status_code == 200
        assert summary.json() == {'exporter': 'down', 'status': 'degraded', 'range': '1h',
                                  'series': [], 'alerts': [], 'generated_at': None,
                                  'source': None}


def test_alert_list_filters_and_limit(auth):
    client, admin, login, user, password, dsn = auth
    seed_alert(dsn, 'b' * 16)
    seed_alert(dsn, 'c' * 16, status='resolved')
    with client_for(dsn) as monitor:
        opened = monitor.get('/admin/alerts', headers=admin).json()
        assert opened['counts']['open'] == 1
        assert all(item['status'] != 'resolved' for item in opened['alerts'])
        every = monitor.get('/admin/alerts?status=all&limit=100', headers=admin).json()
        assert every['counts']['resolved'] == 1
        assert monitor.get('/admin/alerts?limit=101', headers=admin).status_code == 422
        assert monitor.get('/admin/alerts?status=weird', headers=admin).status_code == 422
        assert monitor.get('/admin/alerts?limit=0', headers=admin).status_code == 422


def test_ack_is_idempotent_and_audited_once(auth):
    client, admin, login, user, password, dsn = auth
    alert_id = seed_alert(dsn, 'd' * 16)
    with client_for(dsn) as monitor:
        first = monitor.post('/admin/alerts/' + alert_id + '/ack', headers=admin)
        assert first.status_code == 200
        assert first.json()['status'] == 'acknowledged'
        second = monitor.post('/admin/alerts/' + alert_id + '/ack', headers=admin)
        assert second.status_code == 200
        assert second.json()['status'] == 'acknowledged'
        with connect(dsn) as db:
            assert db.execute('SELECT count(*) AS n FROM alert_ack WHERE alert_id=%s',
                              (alert_id,)).fetchone()['n'] == 1
        assert monitor.post('/admin/alerts/00000000-0000-0000-0000-000000000009/ack',
                            headers=admin).status_code == 404
        assert monitor.post('/admin/alerts/not-a-uuid/ack', headers=admin).status_code == 422


def test_ack_rejects_resolved_alerts(auth):
    client, admin, login, user, password, dsn = auth
    alert_id = seed_alert(dsn, 'e' * 16, status='resolved')
    with client_for(dsn) as monitor:
        assert monitor.post('/admin/alerts/' + alert_id + '/ack', headers=admin).status_code == 409


def test_metrics_summary_range_and_no_secret_material(auth):
    client, admin, login, user, password, dsn = auth
    with client_for(dsn) as monitor:
        body = monitor.get('/admin/metrics/summary?range=24h', headers=admin).json()
        assert body['range'] == '24h'
        assert body['window_seconds'] == 86400
        assert body['exporter'] == 'up'
        text = json.dumps(body)
        assert 'password' not in text and 'secret' not in text
        assert monitor.get('/admin/metrics/summary?range=2h', headers=admin).status_code == 422


def test_internal_metrics_require_loopback(auth):
    client, admin, login, user, password, dsn = auth
    loopback = TestClient(create_app(dsn=dsn, runner=lambda *a: {'ok': True},
                                     monitoring_fetch=lambda url, timeout: SUMMARY),
                          client=('127.0.0.1', 50000))
    with loopback:
        assert loopback.get('/health').status_code == 200
        first = loopback.get('/internal/metrics.json')
        assert first.status_code == 200
        body = first.json()
        assert set(body['counters']) == {'2xx', '3xx', '4xx', '5xx'}
        assert body['counters']['2xx'] >= 1
        assert 0 <= body['latency']['p95']
    remote = TestClient(create_app(dsn=dsn, runner=lambda *a: {'ok': True},
                                   monitoring_fetch=lambda url, timeout: SUMMARY))
    with remote:
        assert remote.get('/internal/metrics.json').status_code == 404
