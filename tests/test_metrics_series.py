"""A series whose source disappeared must stop being exported.

Regression for the frozen `backup_age_seconds{source="mariadb"}` gauge: the
snapshot listed a root once, the root was emptied later, and the exporter kept
the last value forever because `SeriesStore.add()` never expired a key.
"""
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


def load_module():
    spec = importlib.util.spec_from_file_location('cloudpanel_metrics',
                                                  ROOT / 'ops' / 'cloudpanel-metrics.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


metrics = load_module()


class FakeClock:
    def __init__(self, start=1000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def exporter(tmp_path, clock):
    return metrics.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path / 'state',
                            clock=clock, disable_db=True, disable_control_api=True,
                            enable_alerts=False)


def write_snapshot(directory, name, payload):
    (directory / name).write_text(json.dumps(payload), encoding='utf-8')


def test_backup_root_removal_drops_series(tmp_path):
    clock = FakeClock()
    write_snapshot(tmp_path, 'backup.json',
                   {'sources': {'pg_dump': 100, 'cloudpanel': 200, 'mariadb': 19190}})
    exp = exporter(tmp_path, clock)
    exp.collect()

    assert exp.series.latest('backup_age_seconds', {'source': 'mariadb'}) == 19190
    assert exp.series.latest('backup_source_missing', {'source': 'mariadb'}) == 0

    # The fake root disappears from the newest run (same shape as an emptied
    # MariaDB dump directory).
    write_snapshot(tmp_path, 'backup.json', {'sources': {'pg_dump': 160, 'cloudpanel': 260}})
    clock.advance(60)
    exp.collect()

    assert exp.series.latest('backup_age_seconds', {'source': 'mariadb'}) is None
    assert exp.series.latest('backup_source_missing', {'source': 'mariadb'}) == 1
    assert exp.series.latest('backup_age_seconds', {'source': 'pg_dump'}) == 160
    text = exp.prometheus()
    assert 'backup_age_seconds{source="mariadb"}' not in text
    assert 'backup_source_missing{source="mariadb"} 1' in text
    assert exp.signals['backup_missing'] == ['mariadb']

    # A returning root clears the explicit flag; no stale 1 is left behind.
    write_snapshot(tmp_path, 'backup.json',
                   {'sources': {'pg_dump': 220, 'cloudpanel': 320, 'mariadb': 5}})
    clock.advance(60)
    exp.collect()
    assert exp.series.latest('backup_source_missing', {'source': 'mariadb'}) == 0
    assert exp.series.latest('backup_age_seconds', {'source': 'mariadb'}) == 5
    assert exp.signals['backup_missing'] == []


def test_store_expire_is_limited_to_named_families():
    store = metrics.SeriesStore()
    store.add('backup_age_seconds', 10, {'source': 'gone'}, timestamp=100)
    store.add('backup_age_seconds', 20, {'source': 'fresh'}, timestamp=1000)
    store.add('host_load1', 1.0, None, timestamp=100)

    dropped = store.expire(1100, 900, {'backup_age_seconds'})
    assert [dict(key[1]) for key in dropped] == [{'source': 'gone'}]
    assert store.latest('backup_age_seconds', {'source': 'fresh'}) == 20
    # Static families are never expired by the volatile TTL pass.
    assert store.latest('host_load1') == 1.0


def test_missing_mariadb_snapshot_drops_gauges(tmp_path):
    clock = FakeClock()
    write_snapshot(tmp_path, 'mariadb.json',
                   {'ok': True, 'status': {'threads_connected': 3, 'uptime': 900}})
    exp = exporter(tmp_path, clock)
    exp.collect()
    assert exp.series.latest('mariadb_up') == 1
    assert exp.series.latest('mariadb_threads_connected') == 3

    (tmp_path / 'mariadb.json').unlink()
    clock.advance(60)
    exp.collect()
    assert exp.series.latest('mariadb_up') is None
    assert exp.series.latest('mariadb_threads_connected') is None
    assert 'mariadb_up' not in exp.prometheus()


def test_removed_container_is_dropped(tmp_path):
    clock = FakeClock()
    write_snapshot(tmp_path, 'docker.json', {'containers': [
        {'name': 'app-1', 'site': 'site-a', 'state': 'running', 'kind': 'app'},
        {'name': 'app-2', 'site': 'site-b', 'state': 'running', 'kind': 'app'},
    ]})
    exp = exporter(tmp_path, clock)
    exp.collect()
    assert exp.series.latest('docker_container_state',
                             {'site': 'site-b', 'name': 'app-2', 'kind': 'app',
                              'state': 'running', 'health': 'none'}) == 1

    write_snapshot(tmp_path, 'docker.json', {'containers': [
        {'name': 'app-1', 'site': 'site-a', 'state': 'running', 'kind': 'app'},
    ]})
    clock.advance(60)
    exp.collect()
    remaining = exp.series.labels_for('docker_container_state')
    assert [labels['site'] for labels in remaining] == ['site-a']
