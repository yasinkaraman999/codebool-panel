"""Alert hygiene: latency evidence gates, ratchet, cooldown, flaps and seeding."""
import json
from pathlib import Path

import pytest

from test_monitoring_metrics import m


class FakeStore:
    def __init__(self, rows=None):
        self.events = []
        self.rows = rows or []

    def apply(self, events, now=None):
        self.events.extend(events)
        return True

    def load_open(self):
        return self.rows


def obs(rule='disk_used', severity='warning', value=90.0, samples=None,
        site=None, key=None, threshold=85.0):
    return m.observation(rule, 'host', severity, value, threshold, 'Test uyarısı.',
                         site, {'probe': True}, key=key, samples=samples)


def latency(severity='warning', samples=100, value=2.0, max_value=9.0):
    item = m.observation('control_api_latency', 'host', severity, value, 1.5,
                         'API p95.', None,
                         {'samples': samples, 'window_seconds': 300, 'max': max_value},
                         samples=samples)
    return item


def new_engine(**kwargs):
    kwargs.setdefault('clock', lambda: 1000.0)
    return m.AlertEngine(store=FakeStore(), **kwargs)


# ------------------------------------------------------------ latency evidence
def test_latency_needs_four_consecutive_breaches():
    engine = new_engine()
    for _ in range(3):
        assert engine.evaluate([latency()], now=1000.0) == []
    events = engine.evaluate([latency()], now=1000.0)
    assert [event['event'] for event in events] == ['opened']


def test_latency_low_sample_count_never_opens():
    engine = new_engine()
    for _ in range(10):
        assert engine.evaluate([latency(samples=10)], now=1000.0) == []
    assert engine.snapshot() == []


def test_low_sample_count_freezes_an_open_alert_instead_of_resolving_it():
    engine = new_engine()
    for _ in range(4):
        engine.evaluate([latency(samples=100)], now=1000.0)
    fingerprint = next(iter(engine.open))
    for _ in range(10):
        engine.evaluate([latency(samples=5)], now=1200.0)
    assert fingerprint in engine.open
    assert engine.closed == {}


def test_low_sample_count_still_opens_when_the_median_is_slow():
    engine = new_engine()
    item = m.observation('control_api_latency', 'host', 'warning', 2.0, 1.5,
                         'API p95.', None, {'samples': 8}, samples=8, sustained=True)
    for _ in range(3):
        assert engine.evaluate([item], now=1000.0) == []
    events = engine.evaluate([item], now=1000.0)
    assert [event['event'] for event in events] == ['opened']


def test_observations_from_marks_sustained_latency_from_p50():
    quiet = m.observations_from({'control_api_p95': 2.0, 'control_api_p50': 0.01,
                                 'control_api_latency_samples': 8})[0]
    assert 'sustained' not in quiet
    slow = m.observations_from({'control_api_p95': 2.0, 'control_api_p50': 1.8,
                                'control_api_latency_samples': 8})[0]
    assert slow['sustained'] is True
    assert slow['detail']['p50'] == 1.8


def test_min_sample_policy_is_per_rule_and_overridable():
    assert m.policy_for('control_api_latency')['min_samples'] == m.LATENCY_MIN_SAMPLES
    assert m.policy_for('disk_used')['min_samples'] == 0
    assert m.policy_for('disk_used', {'disk_used': {'min_samples': 7}})['min_samples'] == 7


def test_latency_observation_publishes_samples_and_single_max():
    found = m.observations_from({'control_api_p95': 2.0, 'control_api_latency_samples': 40,
                                 'control_api_latency_window': 300,
                                 'control_api_latency_max': 9.5})
    assert len(found) == 1
    assert found[0]['samples'] == 40
    assert found[0]['detail'] == {'samples': 40, 'window_seconds': 300,
                                      'max': 9.5, 'p50': None}
    assert '40 örnek' in found[0]['summary']


def test_constructor_policy_override_changes_the_threshold():
    engine = new_engine(policy={'disk_used': {'breaches': 3}})
    assert engine.evaluate([obs()], now=1000.0) == []
    assert engine.evaluate([obs()], now=1000.0) == []
    assert engine.evaluate([obs()], now=1000.0)[0]['event'] == 'opened'


# ------------------------------------------------------------ severity ratchet
def test_severity_ratchets_up_immediately_while_open():
    engine = new_engine()
    engine.evaluate([obs(severity='warning')], now=1000.0)
    engine.evaluate([obs(severity='warning')], now=1000.0)
    fingerprint = next(iter(engine.open))
    events = engine.evaluate([obs(severity='critical')], now=1030.0)
    assert [event['event'] for event in events] == ['escalated']  # announced once
    assert engine.evaluate([obs(severity='critical')], now=1060.0) == []
    assert engine.open[fingerprint]['severity'] == 'critical'


def test_severity_never_downgrades_while_open():
    engine = new_engine()
    engine.evaluate([obs(severity='critical')], now=1000.0)
    engine.evaluate([obs(severity='critical')], now=1000.0)
    fingerprint = next(iter(engine.open))
    for _ in range(5):
        engine.evaluate([obs(severity='warning')], now=1000.0)
    assert engine.open[fingerprint]['severity'] == 'critical'


# --------------------------------------------------------------- auto-resolve
def test_latency_resolution_needs_four_healthy_evaluations():
    engine = new_engine()
    for _ in range(4):
        engine.evaluate([latency()], now=1000.0)
    for tick in range(3):
        assert engine.evaluate([], now=1030.0 + tick) == []
    events = engine.evaluate([], now=1100.0)
    assert [event['event'] for event in events] == ['resolved']


def test_resolved_notification_carries_resolved_at():
    seen = []
    engine = new_engine(notifier=seen.append)
    for _ in range(2):
        engine.evaluate([obs()], now=1000.0)
    for tick in range(2):
        engine.evaluate([], now=1030.0 + tick)
    resolved = [item for item in seen if item['event'] == 'resolved']
    assert len(resolved) == 1
    assert resolved[0]['alert']['resolved_at'].endswith('Z')


def test_resolution_is_emitted_exactly_once():
    store = FakeStore()
    engine = m.AlertEngine(store=store, clock=lambda: 1000.0)
    engine.evaluate([obs()], now=1000.0)
    engine.evaluate([obs()], now=1000.0)
    engine.evaluate([], now=1010.0)
    engine.evaluate([], now=1020.0)
    engine.evaluate([], now=1030.0)
    assert [event['event'] for event in store.events].count('resolved') == 1


# ------------------------------------------------------------- reopen cooldown
def test_reopen_cooldown_blocks_same_severity_and_allows_escalation():
    engine = new_engine()
    for _ in range(4):
        engine.evaluate([latency(severity='warning')], now=1000.0)
    for _ in range(4):
        engine.evaluate([], now=2000.0)
    assert engine.snapshot() == []
    reopened = []
    for _ in range(4):
        reopened += engine.evaluate([latency(severity='warning')], now=2100.0)
    assert reopened == []
    escalated = []
    for _ in range(4):
        escalated += engine.evaluate([latency(severity='critical', value=9.0)], now=2200.0)
    assert [event['event'] for event in escalated] == ['opened']
    assert escalated[0]['alert']['severity'] == 'critical'


# ---------------------------------------------------------------- flap control
def test_flap_detector_suppresses_after_more_than_three_cycles():
    flap = m.FlapDetector(clock=lambda: 1000.0)
    for cycle in range(3):
        assert flap.record_cycle('disk_used', now=1000.0 + cycle) is False
    assert flap.record_cycle('disk_used', now=1005.0) is True
    assert flap.suppressed(now=1006.0) == ['disk_used']
    assert flap.info('disk_used', now=1006.0)['cycles'] == 4


def test_flap_detector_prunes_cycles_outside_the_window():
    flap = m.FlapDetector(window=3600, max_cycles=3, clock=lambda: 0.0)
    flap.record_cycle('disk_used', now=0.0)
    flap.record_cycle('disk_used', now=0.0)
    flap.record_cycle('disk_used', now=0.0)
    assert flap.record_cycle('disk_used', now=7200.0) is False


def test_flap_detector_clock_injection_drives_expiry():
    now = [1000.0]
    flap = m.FlapDetector(duration=600, clock=lambda: now[0])
    for cycle in range(4):
        flap.record_cycle('disk_used', now=now[0] + cycle)
    assert flap.suppressed(now=now[0]) == ['disk_used']
    now[0] += 1000
    assert flap.suppressed(now=now[0]) == []
    assert flap.record_cycle('disk_used', now=now[0]) is False


def test_flap_state_survives_a_restart(tmp_path):
    path = tmp_path / 'flap.json'
    first = m.FlapDetector(state_path=path)
    for cycle in range(4):
        first.record_cycle('disk_used', now=1000.0 + cycle)
    second = m.FlapDetector(state_path=path)
    assert second.suppressed(now=1005.0) == ['disk_used']
    assert second.info('disk_used', now=1005.0)['cycles'] == 4


def test_engine_emits_one_flapping_summary_and_suppresses_the_source():
    engine = new_engine()
    for _ in range(4):  # four complete open/close cycles
        engine.evaluate([obs()], now=1000.0)
        engine.evaluate([obs()], now=1000.0)
        engine.evaluate([], now=1010.0)
        engine.evaluate([], now=1020.0)
    assert 'disk_used' in engine.flap.suppressed(now=1030.0)
    events = []
    for _ in range(2):
        events = engine.evaluate([obs()], now=1030.0)
    opened = [event for event in events if event['event'] == 'opened']
    assert [event['alert']['rule'] for event in opened] == ['alert_flapping']
    assert opened[0]['alert']['detail']['source'] == 'disk_used'
    assert 'disk_used' not in [state['rule'] for state in engine.snapshot()]


def test_flapping_summary_resolves_when_suppression_lifts():
    engine = new_engine()
    for _ in range(4):
        engine.evaluate([obs()], now=1000.0)
        engine.evaluate([obs()], now=1000.0)
        engine.evaluate([], now=1010.0)
        engine.evaluate([], now=1020.0)
    for _ in range(2):
        engine.evaluate([obs()], now=1030.0)
    assert any(state['rule'] == 'alert_flapping' for state in engine.open.values())
    later = 1030.0 + m.FLAP_SUPPRESS + 10
    for tick in range(2):
        engine.evaluate([], now=later + tick)
    assert not any(state['rule'] == 'alert_flapping' for state in engine.open.values())


# ------------------------------------------------------------ suppression seam
def suppression_file(tmp_path, rules):
    path = tmp_path / 'suppressions.json'
    path.write_text(json.dumps({'version': 1, 'rules': rules}))
    return path


def test_suppression_file_blocks_opening_but_not_resolution(tmp_path):
    path = suppression_file(tmp_path, {'disk_used': {'until': '2033-01-01T00:00:00Z',
                                                    'reason': 'e2e'}})
    suppressions = m.Suppressions(path=path, clock=lambda: 1000.0)
    engine = new_engine(suppressions=suppressions)
    for _ in range(4):
        assert engine.evaluate([obs()], now=1000.0) == []
    assert engine.snapshot() == []
    path.write_text(json.dumps({'version': 1, 'rules': {}}))
    for _ in range(2):
        engine.evaluate([obs()], now=1000.0)
    assert engine.snapshot()
    path.write_text(json.dumps({'version': 1, 'rules': {
        'disk_used': {'until': '2033-01-01T00:00:00Z', 'reason': 'e2e'}}}))
    for tick in range(2):
        engine.evaluate([], now=1010.0 + tick)
    assert engine.snapshot() == []


def test_suppression_file_expiry_allows_opening(tmp_path):
    path = suppression_file(tmp_path, {'disk_used': {'until': '1970-01-01T00:10:00Z'}})
    engine = new_engine(suppressions=m.Suppressions(path=path, clock=lambda: 1000.0))
    for _ in range(2):
        engine.evaluate([obs()], now=1000.0)
    assert engine.snapshot()


def test_suppression_file_ignores_invalid_entries(tmp_path):
    path = suppression_file(tmp_path, {
        'Bad Rule': {'until': '2033-01-01T00:00:00Z'},
        'disk_used': {'reason': 'no expiry'},
        'mem_available': {'until': 'not-a-date'},
    })
    assert m.Suppressions(path=path, clock=lambda: 1000.0).active() == {}


def test_suppression_file_is_optional_and_corrupt_safe(tmp_path):
    missing = m.Suppressions(path=tmp_path / 'missing.json', clock=lambda: 1000.0)
    assert missing.active() == {}
    broken = tmp_path / 'broken.json'
    broken.write_text('{not json')
    assert m.Suppressions(path=broken, clock=lambda: 1000.0).active() == {}


# ------------------------------------------------------------ restart dedup
def seeded_row(**overrides):
    row = {'fingerprint': m.sha_fingerprint('disk_used', 'host'), 'rule': 'disk_used', 'severity': 'critical',
           'scope': 'host', 'site_id': None, 'summary': 'Disk kritik', 'value': 96.0,
           'threshold': 95.0, 'opened_at': '1970-01-01T00:16:40Z',
           'last_seen': '1970-01-01T00:16:40Z', 'resolved_at': None,
           'repeat_count': 3, 'status': 'open'}
    row.update(overrides)
    return row


def test_seed_adopts_open_rows_without_opening_again():
    store = FakeStore()
    engine = m.AlertEngine(store=store, clock=lambda: 1000.0)
    assert engine.seed([seeded_row()]) == 1
    events = engine.evaluate([obs()], now=1000.0)
    assert events == []
    assert len(engine.open) == 1
    assert 'opened' not in [event['event'] for event in store.events]


def test_seed_keeps_an_acknowledged_alert_muted():
    engine = m.AlertEngine(store=FakeStore(), clock=lambda: 1000.0)
    engine.seed([seeded_row(status='acknowledged')])
    seen = []
    engine.notifier = seen.append
    for tick in range(5):
        engine.evaluate([obs()], now=1000.0 + tick)
    assert seen == []


def test_seeded_alert_resolves_once_and_never_duplicates():
    store = FakeStore()
    engine = m.AlertEngine(store=store, clock=lambda: 1000.0)
    engine.seed([seeded_row()])
    engine.evaluate([], now=1010.0)
    engine.evaluate([], now=1020.0)
    engine.evaluate([], now=1030.0)
    assert [event['event'] for event in store.events].count('resolved') == 1
    assert engine.snapshot() == []


def test_seed_ignores_malformed_fingerprints():
    engine = m.AlertEngine(store=FakeStore(), clock=lambda: 1000.0)
    assert engine.seed([{'fingerprint': '../etc/passwd'}, {'rule': 'x'}]) == 0


def test_fingerprint_is_stable_across_engines():
    first = new_engine()
    first.evaluate([obs()], now=1000.0)
    first.evaluate([obs()], now=1000.0)
    second = new_engine()
    second.evaluate([obs()], now=5000.0)
    second.evaluate([obs()], now=5000.0)
    assert list(first.open) == list(second.open)


def test_flapping_fingerprint_is_per_source():
    a = m.observation('alert_flapping', 'source', 'warning', 4, 3, 'x', key='disk_used')
    b = m.observation('alert_flapping', 'source', 'warning', 4, 3, 'x', key='load1')
    assert a['fingerprint'] != b['fingerprint']
    assert a['site_id'] is None


# ---------------------------------------------------------------- store read
def fake_psql(tmp_path, output, code=0):
    script = tmp_path / 'psql'
    script.write_text('#!/bin/sh\ncat <<\'EOF\'\n%s\nEOF\nexit %d\n' % (output, code))
    script.chmod(0o755)
    return str(script)


def test_store_load_open_parses_json_rows(tmp_path):
    store = m.AlertStore(psql=fake_psql(tmp_path, json.dumps([seeded_row()])),
                         database='x', state_dir=tmp_path)
    rows = store.load_open()
    assert rows[0]['fingerprint'] == m.sha_fingerprint('disk_used', 'host')
    assert rows[0]['status'] == 'open'


def test_store_load_open_raises_on_failure(tmp_path):
    store = m.AlertStore(psql=fake_psql(tmp_path, 'boom', code=1),
                         database='x', state_dir=tmp_path)
    with pytest.raises(RuntimeError):
        store.load_open()


def test_store_load_open_handles_empty_output(tmp_path):
    store = m.AlertStore(psql=fake_psql(tmp_path, ''), database='x', state_dir=tmp_path)
    assert store.load_open() == []


def test_observation_rejects_unsafe_fingerprint_keys():
    with pytest.raises(ValueError):
        m.observation('disk_used', 'host', 'warning', 1, 0, 'x', key='../../etc')


def test_backup_sources_open_and_resolve_independently():
    """Two stale roots must be two rows; recovering one keeps the other open."""
    def backup_obs(mariadb_age):
        return m.observations_from({'backups': [
            {'source': 'pg_dump', 'age_seconds': 27 * 3600},
            {'source': 'mariadb', 'age_seconds': mariadb_age}]})

    engine = m.AlertEngine(store=FakeStore(), clock=lambda: 1000.0)
    for _ in range(2):
        engine.evaluate(backup_obs(27 * 3600), now=1000.0)
    assert len(engine.open) == 2
    # mariadb recovers; pg_dump stays stale.
    for index in range(2):
        engine.evaluate(backup_obs(60), now=1100.0 + index * 10)
    rules = [state['rule'] for state in engine.snapshot()]
    assert rules == ['backup_stale']
    assert engine.snapshot()[0]['detail']['source'] == 'pg_dump'


def test_legacy_clp_backup_opens_only_its_own_low_severity_rule():
    engine = m.AlertEngine(store=FakeStore(), clock=lambda: 1000.0)
    signals = {'backups': [], 'clp_backups': [
        {'source': 'clp_backups', 'age_seconds': 15 * 24 * 3600}]}
    for _ in range(2):
        engine.evaluate(m.observations_from(signals), now=1000.0)
    assert [state['rule'] for state in engine.snapshot()] == ['clp_backup_stale']
    assert engine.snapshot()[0]['severity'] == 'warning'
