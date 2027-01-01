"""Alert continuity: host signals, escalation, outbox replay, unknown data."""
import json
import re
import stat

import pytest

from test_monitoring_metrics import m

GIB = 1024 ** 3


class FakeStore:
    def __init__(self, rows=None):
        self.events, self.rows = [], rows or []

    def apply(self, events, now=None):
        self.events.extend(events)
        return True

    def load_open(self):
        return self.rows


def obs(rule='disk_used', severity='warning', value=90.0, detail=None):
    return m.observation(rule, 'host', severity, value, 85.0, '%s %s' % (rule, value),
                         None, detail or {'n': value})


def opened(engine, item, now=1000.0):
    for _ in range(m.policy_for(item['rule'])['breaches']):
        engine.evaluate([dict(item)], now=now)
    assert item['fingerprint'] in engine.open
    return engine.open[item['fingerprint']]


# ------------------------------------------------------------- B1 host signals
class Host:
    """Fake /proc and filesystem."""

    def __init__(self, monkeypatch, disk=50.0, available=50, swap=0, load=0.5, oom=0):
        self.disk, self.available, self.swap, self.load, self.oom = disk, available, swap, load, oom
        monkeypatch.setattr(m, 'read_text', self.read)
        monkeypatch.setattr(m, 'disk_values', lambda _path: {} if self.disk is None else {
            'host_disk_used_percent': self.disk, 'host_inode_used_percent': 10.0})
        monkeypatch.setattr(m, 'chrony_tracking', lambda: None)
        monkeypatch.setattr(m, 'failed_units', lambda previous=(): None)

    def read(self, path):
        if path == '/proc/meminfo':
            return ('MemTotal: 1000 kB\nMemAvailable: %d kB\nSwapTotal: 100 kB\nSwapFree: %d kB\n'
                    % (self.available * 10, 100 - self.swap))
        if path == '/proc/loadavg':
            return '%.2f 0.1 0.1 1/1 1' % self.load
        if path == '/proc/vmstat':
            return 'oom_kill %d\n' % self.oom
        return ''


def service(tmp_path, store=None, **kwargs):
    return m.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path / 'state', disable_db=True,
                            disable_control_api=True, store=store or FakeStore(),
                            clock=lambda: 1000.0, suppress_file=tmp_path / 'none', **kwargs)


def run(exporter, start, seconds):
    for tick in range(seconds):
        exporter.collect(now=float(start + tick))
    return start + seconds


def open_rules(exporter):
    return {s['rule']: s['severity'] for s in exporter.engine.open.values()
            if s['rule'] != 'collector_stale'}


def test_host_rules_open_from_real_collection(tmp_path, monkeypatch):
    Host(monkeypatch, disk=96.0, available=5, swap=90, load=9.0)
    exporter = service(tmp_path)
    run(exporter, 1000, 400)
    assert {'disk_used', 'mem_available', 'swap_used', 'load1'} <= set(open_rules(exporter))
    assert set(open_rules(exporter)[r] for r in ('disk_used', 'mem_available', 'load1')) == {'critical'}


def test_normal_host_and_short_load_spike_stay_quiet(tmp_path, monkeypatch):
    host = Host(monkeypatch, disk=76.0, available=40, swap=45)
    exporter = service(tmp_path)
    now = run(exporter, 1000, 120)
    for _ in range(5):          # two-minute deploys, not consecutive
        host.load = 8.0
        now = run(exporter, now, 120)
        host.load = 0.5
        now = run(exporter, now, 120)
    assert not {'load1', 'swap_used', 'disk_used', 'mem_available'} & set(open_rules(exporter))


def test_oom_kill_between_evaluations_is_not_lost(tmp_path, monkeypatch):
    host = Host(monkeypatch, oom=3)
    exporter = service(tmp_path)
    now = run(exporter, 1000, 31)
    assert 'oom_kill' not in open_rules(exporter)  # an old counter value is no event
    host.oom = 5
    now = run(exporter, now, 40)
    state = next(s for s in exporter.engine.open.values() if s['rule'] == 'oom_kill')
    assert state['value'] == 2
    run(exporter, now, 600)     # stays visible instead of closing after a minute
    assert 'oom_kill' in open_rules(exporter)


def test_missing_disk_reading_keeps_the_open_alert(tmp_path, monkeypatch):
    host = Host(monkeypatch, disk=90.0)
    exporter = service(tmp_path)
    now = run(exporter, 1000, 120)
    host.disk = None
    now = run(exporter, now, 300)
    assert 'disk_used' in open_rules(exporter)
    host.disk = 50.0
    run(exporter, now, 180)
    assert 'disk_used' not in open_rules(exporter)


# --------------------------------------------------------------- B2 escalation
def test_escalation_is_stored_and_notified_once():
    seen, store = [], FakeStore()
    engine = m.AlertEngine(store=store, clock=lambda: 1000.0, notifier=seen.append)
    state = opened(engine, obs())
    state['acked_until'] = 99999.0
    for tick in range(5):
        engine.evaluate([obs(severity='critical', value=97.0)], now=1030.0 + tick * 30)
    assert [e['event'] for e in store.events] == ['opened', 'escalated']
    assert [e['event'] for e in seen] == ['opened', 'escalated']
    assert seen[1]['alert']['severity'] == 'critical' and seen[1]['alert']['value'] == 97.0


def test_restarted_engine_does_not_escalate_an_already_critical_row():
    item = obs(severity='critical')
    engine = m.AlertEngine(store=FakeStore(), clock=lambda: 1000.0)
    engine.seed([{'fingerprint': item['fingerprint'], 'rule': 'disk_used',
                  'severity': 'critical', 'last_seen': m.iso(990.0)}])
    assert engine.evaluate([item], now=1000.0) == []


def test_load_needs_a_lasting_critical_level_to_escalate():
    engine = m.AlertEngine(store=FakeStore(), clock=lambda: 1000.0)
    opened(engine, obs('load1', value=3.0))
    assert engine.evaluate([obs('load1', 'critical', 9.0)], now=1030.0) == []
    engine.evaluate([obs('load1', value=3.0)], now=1060.0)
    events = []
    for tick in range(10):
        events += engine.evaluate([obs('load1', 'critical', 9.0)], now=1100.0 + tick)
    assert [e['event'] for e in events] == ['escalated']


def test_webhook_receives_escalations_where_it_receives_openings():
    event = {'event': 'escalated', 'alert': {'rule': 'disk_used', 'severity': 'critical'}}
    assert m.route_channels({}, event)['webhook'] is True
    resolved_only = {'routes': m.normalize_routes({'webhook': {'events': ['resolved']}})}
    assert m.route_channels(resolved_only, event)['webhook'] is False


# ------------------------------------------------------------------- B3 outbox
@pytest.fixture
def psql(tmp_path):
    """psql stand-in: logs the statement kind and its variables; `down` makes
    every call fail, `down-after` lets that many calls through first."""
    path = tmp_path / 'psql'
    path.write_text(r'''#!/bin/sh
d=$(dirname "$0")
if [ -e "$d/budget" ]; then
  n=$(cat "$d/budget"); [ "$n" -gt 0 ] || { echo 'connection refused' >&2; exit 2; }
  echo $((n-1)) > "$d/budget"
fi
sql=$(cat)
case "$sql" in *INSERT*) k=open;; *notify_due_at=now*) k=escalate;; *"status='resolved'"*) k=resolve;; *) k=repeat;; esac
for a in "$@"; do case "$a" in rule=reject_me) echo 'psql:<stdin>:2: ERROR:  23503' >&2; exit 3;; rule=*) r=${a#rule=};; now=*) t=${a#now=};; esac; done
echo "$k $r $t" >> "$d/log"
''')
    path.chmod(path.stat().st_mode | stat.S_IXUSR)

    class Fake:
        def budget(self, calls):
            target = tmp_path / 'budget'
            target.unlink(missing_ok=True) if calls is None else target.write_text(str(calls))

        @property
        def log(self):
            target = tmp_path / 'log'
            return target.read_text().splitlines() if target.exists() else []

        store = m.AlertStore(psql=str(path), state_dir=tmp_path / 'state')
    return Fake()


def event(kind, rule):
    return {'event': kind, 'fingerprint': 'a' * 16,
            'alert': {'rule': rule, 'severity': 'critical', 'summary': rule}}


def test_outbox_is_replayed_first_in_order_with_original_times(psql):
    psql.budget(0)
    assert psql.store.apply([event('opened', 'pg_down')], now=1000) is False
    assert psql.store.apply([event('opened', 'load1')], now=1030) is False
    psql.budget(None)
    assert psql.store.apply([event('resolved', 'pg_down')], now=1060) is True
    assert psql.log == ['open pg_down ' + m.iso(1000), 'open load1 ' + m.iso(1030),
                        'resolve pg_down ' + m.iso(1060)]
    assert not psql.store.outbox.exists()


def test_replay_failing_halfway_loses_and_repeats_nothing(psql):
    psql.budget(0)
    for index in range(3):
        psql.store.apply([event('opened', 'rule_%d' % index)], now=1000 + index)
    psql.budget(1)
    assert psql.store.apply([event('opened', 'rule_3'), event('opened', 'rule_4')], now=1010) is False
    psql.budget(4 - 1)
    assert psql.store.flush() is False
    psql.budget(None)
    assert psql.store.flush() is True
    assert [line.split()[1] for line in psql.log] == ['rule_%d' % i for i in range(5)]


def test_partly_written_batch_spools_only_the_rest(psql):
    psql.budget(1)
    assert psql.store.apply([event('opened', 'rule_a'), event('opened', 'rule_b')], now=1000) is False
    psql.budget(None)
    assert psql.store.flush() is True
    assert [line.split()[1] for line in psql.log] == ['rule_a', 'rule_b']


def test_refused_event_does_not_block_the_queue(psql, capsys):
    assert psql.store.apply([event('opened', 'reject_me'), event('opened', 'load1')], now=1000)
    assert [line.split()[1] for line in psql.log] == ['load1']
    assert '23503' in capsys.readouterr().err


def test_open_rows_are_adopted_when_the_database_returns(tmp_path, monkeypatch):
    """Restart during the outage: the rows still open must be resolved later."""
    Host(monkeypatch)
    row = {'fingerprint': 'b' * 16, 'rule': 'pg_down', 'severity': 'critical',
           'last_seen': m.iso(900.0), 'status': 'open'}

    class Store(FakeStore):
        up = False

        def load_open(self):
            if not self.up:
                raise RuntimeError('down')
            return self.rows

    store = Store([row])
    exporter = service(tmp_path, store)
    exporter.signals['pg'] = {'ok': False}
    now = run(exporter, 1000, 60)
    store.up = True
    exporter.signals['pg'] = {'ok': True}
    run(exporter, now, 120)
    assert [e['event'] for e in store.events if e['fingerprint'] == 'b' * 16] == ['resolved']


# ------------------------------------------------------------- B4 unknown data
def test_open_alerts_survive_a_missing_source():
    signals = {'failed_units': ['cloudpanel-backup.service'], 'mail_limit': None,
               'clock': {'offset': 9.0, 'synced': True}}
    engine = m.AlertEngine(store=FakeStore(), clock=lambda: 1000.0)

    def evaluate(now):
        engine.evaluate(m.observations_from(signals, now=now), now=now,
                        unknown=m.unknown_rules(signals))
    evaluate(1000.0)
    evaluate(1030.0)
    assert {s['rule'] for s in engine.open.values()} == {'systemd_failure', 'clock_drift'}
    signals.update(failed_units=None, clock=None)
    for tick in range(20):
        evaluate(1100.0 + tick * 30)
    assert {s['rule'] for s in engine.open.values()} == {'systemd_failure', 'clock_drift'}
    signals.update(failed_units=[], clock={'offset': 0.0, 'synced': True})
    evaluate(2000.0)
    evaluate(2030.0)
    assert engine.open == {}


def test_every_rule_declares_its_source():
    source = open(m.__file__, encoding='utf-8').read()
    added = set(re.findall(r"\badd\('([a-z0-9_]+)'", source))
    # site_down has its own hold.
    assert m.unknown_rules({}) == {rule for rule in added if '_' in rule or rule == 'load1'} - {
        'site_down'}


def test_failed_collectors_keep_the_last_signal(tmp_path, monkeypatch):
    Host(monkeypatch)
    exporter = service(tmp_path)
    exporter.signals.update(failed_units=['a.service'],
                            clock={'offset': 9.0, 'synced': True})
    exporter.collect(now=5000.0)
    assert exporter.signals['failed_units'] == ['a.service']
    assert exporter.signals['clock']['offset'] == 9.0


# --------------------------------------------------------- B5 foreign alerts
def test_engine_adopts_no_row_owned_by_the_control_api():
    import billing_ledger, mail_rbl, quota, resource_quota, waf_soak  # noqa: E401
    for rule in (quota.ALERT_RULE, resource_quota.DB_RULE, resource_quota.MAIL_RULE,
                 waf_soak.FP_RULE, billing_ledger.LONG_RULE, billing_ledger.ISSUE_RULE, mail_rbl.RULE):
        assert "'%s'" % rule in m.LOAD_OPEN_SQL.split('NOT IN', 1)[1]


# ----------------------------------------------------------------- B7 detail
def test_long_detail_stays_valid_json_within_the_check():
    detail = {'domain': 'örnek.com', 'findings': [
        {'path': '/htdocs/' + 'ş' * 300 + str(i), 'line': i} for i in range(60)]}
    variables = m.AlertStore(psql='/bin/false')._variables(
        {'event': 'opened', 'fingerprint': 'c' * 16, 'alert': {'rule': 'webshell_suspect',
                                                               'detail': detail}}, 1000)
    stored = json.loads(variables['detail'])
    assert stored['domain'] == 'örnek.com' and stored['findings'] and stored['truncated'] is True
    assert m._jsonb_size(stored) <= m.DETAIL_CAP
    assert m.bounded_detail({'a': [1, 'x\x00y', float('nan')]}) == {'a': [1, 'xy', None]}


# ------------------------------------------------------------------ B8 charts
def test_one_hour_chart_covers_one_hour(tmp_path, monkeypatch):
    Host(monkeypatch)
    exporter = service(tmp_path)
    run(exporter, 10000, 2 * 3600)
    for name, labels in (('host_load1', {}), ('host_disk_used_percent', {'mount': '/'})):
        points = exporter.series.get(name, labels).downsampled(3600)
        assert 3300 <= points[-1][0] - points[0][0] <= 3600


# ------------------------------------------------------ SQL against PostgreSQL
def test_statements_run_on_the_real_schema(pg_dsn):
    import psycopg
    from psycopg.rows import dict_row
    from database import connect
    store = m.AlertStore(psql='/bin/false')

    def execute(sql, kind, severity, now, **alert):
        item = {'event': kind, 'fingerprint': 'd' * 16,
                'alert': dict({'rule': 'disk_used', 'severity': severity, 'summary': severity,
                               'value': 90, 'threshold': 85}, **alert)}
        variables = store._variables(item, now)
        with psycopg.connect(pg_dsn, cursor_factory=psycopg.ClientCursor) as db:
            db.execute(re.sub(r":'(\w+)'", r'%(\1)s', sql), variables)

    def row():
        with connect(pg_dsn) as db:
            return db.execute("SELECT *, now()-notify_due_at < interval '1 minute' AS due"
                              ' FROM alerts').fetchone()

    big = {'numbers': list(range(5000)), 'paths': ['ş' * 500] * 50}
    execute(m.OPEN_SQL, 'opened', 'warning', 1000, detail=big)
    assert row()['due'] and row()['opened_at'].timestamp() == 1000
    with connect(pg_dsn) as db:
        db.execute("UPDATE alerts SET notify_due_at=NULL,status='acknowledged'")
    execute(m.REPEAT_SQL, 'repeat', 'warning', 1100, value=91)
    assert row()['value'] == 91 and not row()['due'] and row()['status'] == 'acknowledged'
    execute(m.ESCALATE_SQL, 'escalated', 'critical', 1200, value=97)
    assert row()['severity'] == 'critical' and row()['due'] and row()['status'] == 'open'
    with psycopg.connect(pg_dsn, row_factory=dict_row) as db:
        assert len(list(db.execute(m.LOAD_OPEN_SQL).fetchone().values())[0]) == 1
    execute(m.RESOLVE_SQL, 'resolved', 'critical', 1300)
    assert row()['resolved_at'].timestamp() == 1300


def test_disk_forecast_needs_steady_growth():
    days = m.disk_forecast_days
    steady = [(ago, 80.0 - 2 * ago) for ago in range(7)]
    assert days(80.0, steady) == 10.0
    assert days(80.0, [list(item) for item in steady if item[0] != 3]) == 10.0
    flat, never = [(ago, 70.0) for ago in range(7)], m.FORECAST_MAX_DAYS
    one_upload = [(ago, 70.0 if ago > 3 else 85.0) for ago in range(7)]
    rotation = [(6, 70.0), (5, 73.0), (4, 76.0), (3, 79.0), (2, 82.0), (1, 85.0), (0, 70.0)]
    assert {days(85.0, item) for item in (flat, one_upload, rotation)} == {never}
    assert days(80.0, steady[:4]) is None and days(80.0, steady[1:]) is None
    assert days(None, steady) is None and days(80.0, []) is None


def test_disk_forecast_alert_from_history(tmp_path, monkeypatch):
    exporter = service(tmp_path)
    exporter.disable_db = False
    exporter.signals['host_disk_used_percent'] = 80.0
    monkeypatch.setattr(m, 'run_psql', lambda sql, *a, **k: json.dumps([[ago, 80 - 2 * ago] for ago in range(7)]))
    exporter.collect_forecast(now=10000.0)
    found = [o for o in m.observations_from(exporter.signals) if o['rule'] == 'disk_forecast']
    assert len(found) == 1 and found[0]['value'] == 10.0
    def broken(*a, **k):
        raise RuntimeError('permission denied')
    monkeypatch.setattr(m, 'run_psql', broken)
    exporter.collect_forecast(now=13600.0)
    assert exporter.signals['disk_forecast_days'] == 10.0 and exporter._due('forecast', m.FORECAST_INTERVAL, 13900.0)


def test_disk_forecast_sql_on_the_real_schema(pg_dsn):
    psycopg = pytest.importorskip('psycopg')
    with psycopg.connect(pg_dsn) as db:
        db.execute("DELETE FROM metric_history WHERE key='host:disk'")
        db.execute("INSERT INTO metric_history(key,ts,value) SELECT 'host:disk',"
                   " now()-g*interval '1 hour'-n*interval '5 minutes',80-g/24 FROM"
                   " generate_series(0,143) g, generate_series(0,11) n WHERE g/24<>5 OR g%24<3")
        rows = db.execute(m.FORECAST_SQL).fetchone()[0]
        db.rollback()
    assert sorted(ago for ago, _ in rows) == [0, 1, 2, 3, 4]
