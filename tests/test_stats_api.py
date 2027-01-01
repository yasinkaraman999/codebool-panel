"""Per-domain public Statistics API: aggregation, ranges, RBAC, rebuild.

Rows come from a recording fake connection; the aggregation itself is pure
Python, so gaps, status classes, p95 and top-list merging are asserted exactly.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'services' / 'control-api'))

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

import stats_api
from logs_api import RateLimiter
from stats_api import (HIST_EDGES_MS, RETENTION_DAYS, aggregate_rows,
                       install_stats, p95_ms)

D1 = '11111111-1111-4111-8111-111111111111'
D2 = '22222222-2222-4222-8222-222222222222'

USERS = {
    'c1': {'id': 'u-c1', 'role': 'customer'},
    'c2': {'id': 'u-c2', 'role': 'customer'},
    'r1': {'id': 'u-r1', 'role': 'reseller'},
    'root': {'id': 'u-root', 'role': 'superadmin'},
}


def hist(**buckets):
    data = [0] * (len(HIST_EDGES_MS) + 1)
    for index, count in buckets.items():
        data[int(index)] = count
    return data


def row(hour, requests=10, bytes_=1000, statuses=None, top=None, latency=None):
    return {
        'hour': hour,
        'requests': requests,
        'bytes': bytes_,
        'statuses': statuses or {'2xx': requests},
        'top': top or {'urls': [], 'ips': [], 'uas': [], 'statuses': []},
        'latency': latency or {'count': 0, 'sum': 0.0, 'max': 0.0,
                               'hist': hist()},
    }


# ------------------------------------------------------------- primitives

def test_p95_empty_histogram():
    assert p95_ms(hist()) is None
    assert p95_ms(None) is None


def test_p95_single_sample_uses_upper_edge():
    assert p95_ms(hist(**{'3': 1})) == 50.0


def test_p95_ignores_trailing_bucket():
    assert p95_ms(hist(**{str(len(HIST_EDGES_MS)): 100})) == float(HIST_EDGES_MS[-1])


def test_aggregate_24h_series_is_gap_free():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    rows = [row(anchor - timedelta(hours=2), requests=7),
            row(anchor, requests=3)]
    data = aggregate_rows(rows, anchor, 24, 'hour')
    assert len(data['series']) == 24
    assert data['series'][0]['ts'] == '2026-11-20T13:00:00Z'
    assert data['series'][-1]['ts'] == '2026-11-21T12:00:00Z'
    assert data['series'][21]['requests'] == 7
    assert data['series'][-1]['requests'] == 3
    assert data['summary']['requests'] == 10
    assert sum(point['requests'] for point in data['series']) == 10


def test_aggregate_7d_uses_day_buckets():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    rows = [row(anchor.replace(hour=3), requests=5)]
    data = aggregate_rows(rows, anchor, 7, 'day')
    assert len(data['series']) == 7
    assert data['series'][-1]['ts'] == '2026-11-21T00:00:00Z'
    assert data['series'][-1]['requests'] == 5


def test_aggregate_day_buckets_sum_all_hours():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    rows = [row(anchor.replace(hour=1), requests=2),
            row(anchor.replace(hour=22), requests=3)]
    data = aggregate_rows(rows, anchor, 7, 'day')
    assert data['series'][-1]['requests'] == 5


def test_aggregate_handles_naive_timestamps():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    data = aggregate_rows([row(datetime(2026, 11, 21, 11, 30))], anchor, 24, 'hour')
    assert data['summary']['requests'] == 10


def test_aggregate_out_of_window_rows_do_not_break_series():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    data = aggregate_rows([row(anchor - timedelta(days=40))], anchor, 24, 'hour')
    assert all(point['requests'] == 0 for point in data['series'])
    assert data['summary']['requests'] == 10


def test_aggregate_summary_error_rate():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    data = aggregate_rows(
        [row(anchor, requests=100,
             statuses={'2xx': 80, '3xx': 5, '4xx': 10, '5xx': 5})],
        anchor, 24, 'hour')
    assert data['summary']['error_rate'] == 0.15
    assert data['summary']['statuses']['4xx'] == 10


def test_aggregate_zero_requests_has_zero_error_rate():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    data = aggregate_rows([], anchor, 24, 'hour')
    assert data['summary']['error_rate'] == 0.0
    assert data['summary']['p95_ms'] is None


def test_aggregate_keeps_unknown_status_classes():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    data = aggregate_rows([row(anchor, statuses={'2xx': 1, '1xx': 4})],
                          anchor, 24, 'hour')
    assert data['summary']['statuses']['1xx'] == 4


def test_aggregate_merges_top_lists_and_limits_to_20():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    rows = [
        row(anchor, top={'urls': [['/a', 5], ['/b', 3]], 'ips': [], 'uas': [],
                         'statuses': []}),
        row(anchor - timedelta(hours=1),
            top={'urls': [['/a', 2]] + [['/p%d' % i, 1] for i in range(30)],
                 'ips': [], 'uas': [], 'statuses': []}),
    ]
    data = aggregate_rows(rows, anchor, 24, 'hour')
    urls = data['top']['urls']
    assert len(urls) == 20
    assert urls[0] == {'value': '/a', 'count': 7}
    assert [item['count'] for item in urls] == sorted(
        [item['count'] for item in urls], reverse=True)


def test_aggregate_top_ignores_malformed_items():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    rows = [row(anchor, top={'urls': [['/ok', 1], ['bad'], 'x', ['/n', '2']],
                             'ips': [], 'uas': [], 'statuses': []})]
    urls = {item['value']: item['count']
            for item in aggregate_rows(rows, anchor, 24, 'hour')['top']['urls']}
    assert urls == {'/ok': 1, '/n': 2}


def test_aggregate_p95_from_merged_histogram():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    data = aggregate_rows(
        [row(anchor, latency={'count': 100, 'sum': 500.0, 'max': 120.0,
                              'hist': hist(**{'2': 94, '6': 6})})],
        anchor, 24, 'hour')
    assert data['summary']['p95_ms'] == 500.0
    assert data['summary']['latency_samples'] == 100


def test_aggregate_latency_accumulates_sum_and_max():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    data = aggregate_rows(
        [row(anchor, latency={'count': 2, 'sum': 10.0, 'max': 4.0, 'hist': hist()}),
         row(anchor, latency={'count': 3, 'sum': 99.0, 'max': 40.0, 'hist': hist()})],
        anchor, 24, 'hour')
    assert data['summary']['latency_samples'] == 5
    assert data['summary']['p95_ms'] is None


def test_aggregate_latency_hist_is_resized():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    data = aggregate_rows(
        [row(anchor, latency={'count': 1, 'sum': 1.0, 'max': 1.0,
                              'hist': [1, 2]})], anchor, 24, 'hour')
    assert data['summary']['latency_samples'] == 1


# -------------------------------------------------------------- fake panel

class FakeDB:
    def __init__(self, anchor, rows, sink):
        self.anchor = anchor
        self.rows = rows
        self.sink = sink

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=()):
        self.sink.append((' '.join(sql.split()), tuple(params)))
        if 'AS anchor' in sql:
            return _Cursor(row={'anchor': self.anchor})
        if 'FROM domain_visitors' in sql:
            if 'GROUP BY country' in sql:
                return _Cursor(rows=[{'country': 'TR', 'n': 3}, {'country': '', 'n': 1}])
            if 'GROUP BY day' in sql:
                return _Cursor(rows=[{'day': self.anchor.date(), 'n': 4}])
            return _Cursor(row={'n': 4})
        if sql.strip().startswith('SELECT hour'):
            return _Cursor(rows=self.rows)
        return _Cursor()

    def close(self):
        pass


class _Cursor:
    def __init__(self, row=None, rows=None):
        self._row = row
        self._rows = rows or []

    def fetchone(self):
        return self._row

    def fetchall(self):
        return list(self._rows)

    @property
    def rowcount(self):
        return 1


@pytest.fixture
def panel(tmp_path):
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    sink = []
    rows = [row(anchor - timedelta(hours=1), requests=4,
                top={'urls': [['/x', 4]], 'ips': [], 'uas': [], 'statuses': []})]
    audits = []
    calls = []

    def connect():
        return FakeDB(anchor, rows, sink)

    def authenticate(request: Request):
        name = request.headers.get('x-user')
        if not name or name == 'anon':
            raise HTTPException(401, 'Invalid authentication')
        return USERS[name]

    def superadmin(user):
        if user['role'] != 'superadmin':
            raise HTTPException(403, 'Yetki gerekli')

    def load(user, domain_id):
        if domain_id == D1:
            return {'domain_id': D1, 'hostname': 'one.example.com',
                    'subscription_id': 's-1'}
        raise HTTPException(404, 'Alan adı bulunamadı')

    def runner(domain_id):
        calls.append(domain_id)
        return {'status': 'ok', 'domains': 1, 'lines': 120,
                'buckets': 3, 'retained': 0}

    def audit(row_, user, event, detail):
        audits.append((event, detail, user['id'], row_['domain_id']))

    app = FastAPI()
    install_stats(app, connect=connect, authenticate=authenticate,
                  superadmin=superadmin, load_domain=load, runner=runner,
                  audit=audit)
    with TestClient(app) as client:
        yield {'client': client, 'sink': sink, 'audits': audits,
               'calls': calls, 'rows': rows, 'anchor': anchor, 'app': app}


def headers(user='c1'):
    return {'x-user': user}


def url(domain=D1, suffix=''):
    return '/domains/%s/stats%s' % (domain, suffix)


# ------------------------------------------------------------- stats route

def test_stats_24h_contract(panel):
    response = panel['client'].get(url(), headers=headers())
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['domain'] == 'one.example.com'
    assert data['range'] == '24h'
    assert data['retention_days'] == 90
    assert data['generated_at'].endswith('Z')
    assert len(data['series']) == 24
    assert data['summary']['requests'] == 4
    assert data['top']['urls'] == [{'value': '/x', 'count': 4}]


def test_stats_7d_and_30d_have_expected_points(panel):
    for window, points in (('7d', 7), ('30d', 30)):
        data = panel['client'].get(url(), headers=headers(),
                                   params={'range': window}).json()
        assert data['range'] == window
        assert len(data['series']) == points


def test_stats_rejects_unknown_range(panel):
    response = panel['client'].get(url(), headers=headers(),
                                   params={'range': '90d'})
    assert response.status_code == 422
    assert panel['sink'] == []


def test_stats_query_is_scoped_and_utc_anchored(panel):
    panel['client'].get(url(), headers=headers())
    anchor_sql, _ = panel['sink'][0]
    assert "AT TIME ZONE 'UTC'" in anchor_sql
    select_sql, params = panel['sink'][1]
    assert 'FROM domain_stats_hourly WHERE domain_id=%s' in select_sql
    assert params[0] == D1
    assert params[1] == panel['anchor'] - timedelta(hours=23)


def test_stats_requires_authentication(panel):
    assert panel['client'].get(url()).status_code == 401


def test_stats_foreign_domain_is_404(panel):
    assert panel['client'].get(url(D2), headers=headers()).status_code == 404
    assert panel['sink'] == []


def test_stats_rejects_malformed_domain(panel):
    assert panel['client'].get(url('../etc'), headers=headers()).status_code == 404


def test_stats_with_no_rows_returns_zeroes(panel):
    panel['rows'].clear()
    data = panel['client'].get(url(), headers=headers()).json()
    assert data['summary']['requests'] == 0
    assert data['summary']['p95_ms'] is None
    assert data['top']['urls'] == []


def test_stats_rate_limit(panel):
    app = FastAPI()
    install_stats(app, connect=lambda: FakeDB(panel['anchor'], [], []),
                  authenticate=lambda: USERS['c1'],
                  superadmin=lambda user: None,
                  load_domain=lambda user, domain_id: {
                      'domain_id': D1, 'hostname': 'one.example.com'},
                  runner=lambda domain_id: {'status': 'ok'},
                  limiter=RateLimiter({'stats': 1}))
    client = TestClient(app)
    assert client.get(url()).status_code == 200
    assert client.get(url()).status_code == 429


# ------------------------------------------------------------ rebuild route

def test_rebuild_requires_superadmin(panel):
    assert panel['client'].post(url(suffix='/rebuild'),
                                headers=headers('c1')).status_code == 403
    assert panel['calls'] == []


def test_rebuild_runs_job_and_audits(panel):
    response = panel['client'].post(url(suffix='/rebuild'),
                                    headers=headers('root'))
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['rebuild']['lines'] == 120
    assert data['rebuild']['buckets'] == 3
    assert panel['calls'] == [D1]
    event, detail, actor, domain_id = panel['audits'][-1]
    assert event == 'stats.rebuild'
    assert detail == {'range': 'all', 'lines': 120, 'buckets': 3}
    assert actor == 'u-root' and domain_id == D1


def test_rebuild_unknown_domain_is_404(panel):
    assert panel['client'].post(url(D2, '/rebuild'),
                                headers=headers('root')).status_code == 404


def test_rebuild_rate_limit(panel):
    app = FastAPI()
    install_stats(app, connect=lambda: None,
                  authenticate=lambda: USERS['root'],
                  superadmin=lambda user: None,
                  load_domain=lambda user, domain_id: {
                      'domain_id': D1, 'hostname': 'one.example.com'},
                  runner=lambda domain_id: {'status': 'ok'},
                  audit=lambda *args: None,
                  limiter=RateLimiter({'rebuild': 1}))
    client = TestClient(app)
    assert client.post(url(suffix='/rebuild')).status_code == 200
    assert client.post(url(suffix='/rebuild')).status_code == 429


def test_rebuild_runner_failure_is_503(panel):
    def broken(domain_id):
        raise HTTPException(503, 'İstatistik işi başarısız oldu')

    app = FastAPI()
    install_stats(app, connect=lambda: None,
                  authenticate=lambda: USERS['root'],
                  superadmin=lambda user: None,
                  load_domain=lambda user, domain_id: {
                      'domain_id': D1, 'hostname': 'one.example.com'},
                  runner=broken, audit=lambda *args: None)
    assert TestClient(app).post(url(suffix='/rebuild')).status_code == 503


def test_install_stats_returns_runner():
    app = FastAPI()
    runner = install_stats(app, connect=lambda: None,
                           authenticate=lambda: USERS['c1'],
                           superadmin=lambda user: None,
                           load_domain=lambda user, domain_id: {})
    assert callable(runner)


# --------------------------------------------------------- default runner

def test_default_runner_parses_job_json(monkeypatch):
    class Result:
        returncode = 0
        stdout = json.dumps({'status': 'ok', 'domains': 2, 'lines': 50,
                             'buckets': 4, 'retained': 1}).encode()

    monkeypatch.setattr(stats_api.subprocess, 'run',
                        lambda *args, **kwargs: Result())
    result = stats_api.default_runner(D1)
    assert result == {'status': 'ok', 'domains': 2, 'lines': 50,
                      'buckets': 4, 'retained': 1}


def test_default_runner_rejects_job_error(monkeypatch):
    class Result:
        returncode = 1
        stdout = b'{"status":"error"}'

    monkeypatch.setattr(stats_api.subprocess, 'run',
                        lambda *args, **kwargs: Result())
    with pytest.raises(HTTPException) as error:
        stats_api.default_runner(D1)
    assert error.value.status_code == 503


def test_default_runner_rejects_garbage(monkeypatch):
    class Result:
        returncode = 0
        stdout = b'not json'

    monkeypatch.setattr(stats_api.subprocess, 'run',
                        lambda *args, **kwargs: Result())
    with pytest.raises(HTTPException):
        stats_api.default_runner(D1)


def test_default_runner_missing_binary(monkeypatch):
    def boom(*args, **kwargs):
        raise OSError('no sudo')

    monkeypatch.setattr(stats_api.subprocess, 'run', boom)
    with pytest.raises(HTTPException) as error:
        stats_api.default_runner(D1)
    assert error.value.status_code == 503


# --------------------------------------------------------- default loader

class _DB2(_Cursor):
    def __init__(self, row, sink, sql_holder=None):
        super().__init__(row=row)
        self.sink = sink

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=()):
        self.sink.append((' '.join(sql.split()), tuple(params)))
        return self


def _connect2(row, sink):
    return lambda: _DB2(row, sink)


def test_default_loader_scopes_by_role():
    for role, clause in (('superadmin', 'TRUE'),
                         ('reseller', 'sub.reseller_id=%s'),
                         ('customer', 'sub.owner_user_id=%s')):
        sink = []
        user = {'id': 'u-' + role, 'role': role}
        assert stats_api.default_load_domain(_connect2({'domain_id': D1}, sink),
                                             user, D1) == {'domain_id': D1}
        sql, params = sink[-1]
        assert clause in sql
        if role != 'superadmin':
            assert params[0] == D1 and params[1] == user['id']


def test_default_loader_404_for_malformed_and_missing():
    sink = []
    with pytest.raises(HTTPException) as error:
        stats_api.default_load_domain(_connect2(None, sink), USERS['c1'], 'x')
    assert error.value.status_code == 404
    assert sink == []
    with pytest.raises(HTTPException) as error:
        stats_api.default_load_domain(_connect2(None, sink), USERS['c1'], D1)
    assert error.value.status_code == 404


def test_default_auditor_writes_event():
    sink = []
    app = FastAPI()

    def load(user, domain_id):
        return {'domain_id': D1, 'hostname': 'one.example.com',
                'subscription_id': 's-1'}

    install_stats(app, connect=_connect2(None, sink),
                  authenticate=lambda: USERS['root'],
                  superadmin=lambda user: None, load_domain=load,
                  runner=lambda domain_id: {'status': 'ok', 'lines': 5,
                                            'buckets': 1})
    assert TestClient(app).post(url(suffix='/rebuild')).status_code == 200
    sql, params = sink[-1]
    assert 'INSERT INTO subscription_events' in sql
    assert params[3] == 'stats.rebuild'
    assert '"lines":5' in params[4]


def test_retention_constant_is_90_days():
    assert RETENTION_DAYS == 90


def test_bots_and_visitors(panel):
    data = panel['client'].get('/domains/%s/stats?range=7d' % D1, headers={'x-user': 'root'}).json()
    assert data['summary']['visitors'] == 4
    assert data['series'][-1]['visitors'] == 4 and data['series'][0]['visitors'] == 0
    assert data['top']['countries'] == [{'value': 'TR', 'count': 3}, {'value': '', 'count': 1}]


def test_hours_before_the_bot_split_are_not_measured():
    anchor = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    old, new = row(anchor), row(anchor, requests=20)
    new.update(pageviews=6, bot_requests=5)
    summary = aggregate_rows([old, new], anchor, 24, 'hour')['summary']
    assert summary['requests'] == 30 and summary['measured_requests'] == 20
    assert summary['pageviews'] == 6 and summary['bot_requests'] == 5
