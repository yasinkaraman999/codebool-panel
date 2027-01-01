"""Probe hardening: transient saturation must not open a critical alert.

Both directions are pinned here: a single slow/failed probe stays healthy
(retry or process-level fallback), while a genuinely dead server is still
reported down on the same collection cycle.
"""
import importlib.machinery
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
COLLECTOR = ROOT / 'ops' / 'cloudpanel-metrics-collect'
METRICS = ROOT / 'ops' / 'cloudpanel-metrics.py'


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


c = load('collector_probe_test', COLLECTOR)
m = load('metrics_probe_test', METRICS)


@pytest.fixture
def collector(monkeypatch, tmp_path):
    cnf = tmp_path / 'mariadb-admin.cnf'
    cnf.write_text('[client]\n')
    monkeypatch.setattr(c, 'MARIADB_CNF', str(cnf))
    monkeypatch.setattr(c, 'MARIADB', str(tmp_path / 'missing-mariadb'))
    monkeypatch.setattr(c, 'MYSQL', str(cnf))  # exists -> selected client
    monkeypatch.setattr(c, 'MARIADB_ADMIN', str(tmp_path / 'missing-admin'))
    monkeypatch.setattr(c, 'MYSQLADMIN', str(cnf))
    monkeypatch.setattr(c.time, 'sleep', lambda *_: None)
    monkeypatch.setattr(c.random, 'uniform', lambda *_: 0.0)
    return c


def test_mariadb_single_timeout_then_success_is_up(collector, monkeypatch):
    calls = []

    def query(client, timeout):
        calls.append(('query', timeout))
        if len(calls) == 1:
            raise TimeoutError('saturated')
        return {'threads_connected': 2}

    monkeypatch.setattr(collector, 'mariadb_query', query)
    monkeypatch.setattr(collector, 'mariadb_ping', lambda timeout: False)
    payload = collector.collect_mariadb()
    assert payload['ok'] is True
    assert payload['status'] == {'threads_connected': 2}
    assert [name for name, _ in calls] == ['query', 'query']
    assert all(timeout == collector.PROBE_TIMEOUT for _, timeout in calls)


def test_mariadb_timeout_with_ping_alive_is_up(collector, monkeypatch):
    monkeypatch.setattr(collector, 'mariadb_query',
                        lambda client, timeout: (_ for _ in ()).throw(TimeoutError()))
    monkeypatch.setattr(collector, 'mariadb_ping', lambda timeout: True)
    payload = collector.collect_mariadb()
    assert payload['ok'] is True
    assert payload['status'] == {}


def test_mariadb_dead_after_retries_is_down(collector, monkeypatch):
    queries, pings = [], []
    monkeypatch.setattr(collector, 'mariadb_query',
                        lambda client, timeout: queries.append(timeout) or
                        (_ for _ in ()).throw(TimeoutError()))
    monkeypatch.setattr(collector, 'mariadb_ping',
                        lambda timeout: pings.append(timeout) and False)
    payload = collector.collect_mariadb()
    assert payload['ok'] is False
    assert len(queries) == collector.PROBE_ATTEMPTS == 2
    assert len(pings) == collector.PROBE_ATTEMPTS == 2


def test_probe_timeout_is_jittered(collector, monkeypatch):
    monkeypatch.setattr(collector.random, 'uniform', lambda low, high: high)
    assert collector.PROBE_TIMEOUT == 3.0
    assert collector.probe_timeout() == 4.0


class _Response:
    def __init__(self, status):
        self.status = status

    def read(self, size):
        return b''


class _Connection:
    def __init__(self, results):
        self.results = results
        self.status = None

    def request(self, *args, **kwargs):
        self.status = self.results.pop(0)
        if isinstance(self.status, Exception):
            raise self.status

    def getresponse(self):
        return _Response(self.status)

    def close(self):
        pass


def service(tmp_path, results):
    instance = m.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path,
                                disable_db=True, enable_alerts=False)
    state = {'results': list(results)}
    m._connection_original = getattr(m, '_connection_original', m._connection)

    def connection(url, timeout):
        assert timeout >= m.API_PROBE_TIMEOUT
        return _Connection(state['results']), '/health'

    m._connection = connection
    m.http_json = lambda *a, **k: {}
    return instance, state


def test_control_api_probe_retries_after_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr(m.time, 'sleep', lambda *_: None)
    monkeypatch.setattr(m.random, 'uniform', lambda *_: 0.0)
    instance, _ = service(tmp_path, [TimeoutError('saturated'), 200])
    try:
        instance.collect_control_api(now=1000)
    finally:
        m._connection = m._connection_original
    assert instance.signals['control_api_up'] == 1
    assert instance.series.latest('control_api_up') == 1


def test_control_api_down_after_two_failed_attempts(tmp_path, monkeypatch):
    monkeypatch.setattr(m.time, 'sleep', lambda *_: None)
    monkeypatch.setattr(m.random, 'uniform', lambda *_: 0.0)
    instance, state = service(tmp_path, [TimeoutError('down'), TimeoutError('down')])
    try:
        instance.collect_control_api(now=1000)
    finally:
        m._connection = m._connection_original
    assert instance.signals['control_api_up'] == 0
    assert instance.series.latest('control_api_up') == 0
    assert state['results'] == []
    # One collection is one breaker failure, not one per attempt.
    assert instance.breaker.state['control_api']['failures'] == 1


def test_host_down_reopen_cooldown_is_extended():
    for rule in ('mariadb_down', 'control_api_down'):
        policy = m.policy_for(rule)
        # The probe itself already retried twice; one failed collection is
        # therefore enough evidence, and the state-change path evaluates it
        # immediately (real stop stays under the 60 s budget).
        assert policy['breaches'] == 1
        assert policy['reopen_cooldown'] == 1800


def test_control_api_failure_forces_same_pass_evaluation(tmp_path, monkeypatch):
    monkeypatch.setattr(m.time, 'sleep', lambda *_: None)
    monkeypatch.setattr(m.random, 'uniform', lambda *_: 0.0)
    instance, _ = service(tmp_path, [TimeoutError('down'), TimeoutError('down')])
    instance.signals['control_api_up'] = 1
    instance._timers['evaluate'] = 1000
    try:
        instance.collect_control_api(now=1000)
    finally:
        m._connection = m._connection_original
    assert instance._timers['evaluate'] == 0


def test_mariadb_failure_forces_same_pass_evaluation(tmp_path):
    (tmp_path / 'mariadb.json').write_text('{"ok": false, "status": {}}')
    (tmp_path / 'docker.json').write_text('{"ok": true, "containers": []}')
    instance = m.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path,
                                disable_db=True, enable_alerts=False)
    instance.signals['mariadb'] = {'ok': True}
    instance._timers['evaluate'] = 1000
    instance.collect_snapshots(now=1000)
    assert instance.signals['mariadb'] == {'ok': False}
    assert instance._timers['evaluate'] == 0


def test_a_deploy_is_not_reported_as_an_outage(tmp_path, monkeypatch):
    monkeypatch.setattr(m.time, 'sleep', lambda *_: None)
    monkeypatch.setattr(m.random, 'uniform', lambda *_: 0.0)
    monkeypatch.setattr(m, 'deploy_running', lambda: True)
    instance, _ = service(tmp_path, [TimeoutError('down'), TimeoutError('down')])
    instance.signals['control_api_up'] = 1
    instance._timers['evaluate'] = 1000
    try:
        instance.collect_control_api(now=1000)
    finally:
        m._connection = m._connection_original
    assert 'control_api_up' not in instance.signals
    assert instance._timers['evaluate'] == 1000
    assert instance.breaker.allow('control_api')


def test_only_a_fresh_file_of_root_counts_as_a_deploy(tmp_path, monkeypatch):
    import time
    from types import SimpleNamespace
    flag = tmp_path / 'flag'
    assert m.deploy_running(flag) is False
    owner, age = [0], [5]
    monkeypatch.setattr(m.os, 'lstat', lambda _path: SimpleNamespace(
        st_uid=owner[0], st_mtime=time.time() - age[0]))
    assert m.deploy_running(flag) is True
    age[0] = m.DEPLOY_MAX_SECONDS + 1
    assert m.deploy_running(flag) is False
    owner[0], age[0] = 1000, 5
    assert m.deploy_running(flag) is False
