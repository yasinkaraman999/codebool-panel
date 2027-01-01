"""Alert hysteresis, dedup/cooldown, ack mute and webhook delivery."""
import hashlib
import hmac
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from test_monitoring_metrics import m


class FakeStore:
    def __init__(self):
        self.events = []

    def apply(self, events, now=None):
        self.events.extend(events)
        return True


class Handler(BaseHTTPRequestHandler):
    calls = []
    responses = {'/ok': 200, '/bad': 400, '/redirect': 302}

    def log_message(self, *_args):
        return

    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length)
        Handler.calls.append({'path': self.path, 'body': body,
                              'signature': self.headers.get('X-CloudPanel-Signature')})
        code = Handler.responses.get(self.path, 200)
        if self.path == '/fail' and len(Handler.calls) < 3:
            code = 500
        self.send_response(code)
        if code == 302:
            self.send_header('Location', '/ok')
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')


@pytest.fixture
def webhook_server():
    Handler.calls = []
    Handler.responses = {'/ok': 200, '/bad': 400, '/redirect': 302}
    server = HTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield 'http://127.0.0.1:%d' % server.server_address[1]
    server.shutdown()
    server.server_close()


def config(tmp_path, url, secret='s3cret', mode=0o600):
    path = tmp_path / 'webhook.json'
    path.write_text(json.dumps({'version': 1, 'url': url, 'secret': secret}))
    path.chmod(mode)
    return path


def test_webhook_payload_is_signed_and_has_no_secrets(tmp_path, webhook_server):
    path = config(tmp_path, webhook_server + '/ok')
    webhook = m.Webhook(config_path=path, delays=(0, 0, 0))
    event = {'version': 1, 'event': 'opened', 'alert': {'id': 'a' * 16, 'rule': 'disk_used',
             'severity': 'critical', 'scope': 'host', 'site_id': None,
             'summary': 'Disk kritik', 'value': 95.2, 'threshold': 95.0}}
    assert webhook.send(event) is True
    call = Handler.calls[0]
    assert call['path'] == '/ok'
    body = json.loads(call['body'])
    assert body == event
    assert call['signature'] == 'sha256=' + hmac.new(b's3cret', call['body'],
                                                     hashlib.sha256).hexdigest()
    text = call['body'].decode()
    for secret in ('s3cret', 'password', 'token'):
        assert secret not in text


def test_webhook_retries_5xx_but_not_4xx(tmp_path, webhook_server):
    retrying = m.Webhook(config_path=config(tmp_path, webhook_server + '/fail'), delays=(0, 0, 0))
    assert retrying.send({'version': 1, 'event': 'opened', 'alert': {}}) is True
    assert len(Handler.calls) == 3
    Handler.calls = []
    rejecting = m.Webhook(config_path=config(tmp_path, webhook_server + '/bad'), delays=(0, 0, 0))
    assert rejecting.send({'version': 1, 'event': 'opened', 'alert': {}}) is False
    assert len(Handler.calls) == 1


def test_webhook_refuses_redirects_and_insecure_config(tmp_path, webhook_server):
    redirecting = m.Webhook(config_path=config(tmp_path, webhook_server + '/redirect'), delays=(0, 0, 0))
    assert redirecting.send({'version': 1, 'event': 'opened', 'alert': {}}) is False
    assert not any(call['path'] == '/ok' for call in Handler.calls)
    insecure = m.Webhook(config_path=config(tmp_path, webhook_server + '/ok', mode=0o644))
    assert insecure.config() is None
    assert insecure.send({'version': 1, 'event': 'opened', 'alert': {}}) is False


def one_observation(value=95.0):
    return [m.observation('disk_used', 'host', 'critical', value, 95.0,
                          'Disk kullanımı kritik.')]


def test_two_samples_open_and_one_never_does():
    store, now = FakeStore(), [1000.0]
    engine = m.AlertEngine(store=store, clock=lambda: now[0])
    assert engine.evaluate(one_observation(), now=now[0]) == []
    events = engine.evaluate(one_observation(), now=now[0] + 30)
    assert [event['event'] for event in events] == ['opened']
    assert len(store.events) == 1
    assert len(engine.open) == 1


def test_repeat_notification_respects_cooldown():
    store, now = FakeStore(), [1000.0]
    engine = m.AlertEngine(store=store, clock=lambda: now[0])
    engine.evaluate(one_observation(), now=now[0])
    engine.evaluate(one_observation(), now=now[0] + 30)
    assert engine.evaluate(one_observation(), now=now[0] + 60) == []
    assert engine.evaluate(one_observation(), now=now[0] + 3601) == []
    events = engine.evaluate(one_observation(), now=now[0] + 7201)
    assert [event['event'] for event in events] == ['repeat']


def test_ack_mutes_until_resolution_or_24_hours():
    store, now = FakeStore(), [1000.0]
    engine = m.AlertEngine(store=store, clock=lambda: now[0])
    engine.evaluate(one_observation(), now=now[0])
    engine.evaluate(one_observation(), now=now[0] + 30)
    fingerprint = next(iter(engine.open))
    engine.acknowledge(fingerprint, now[0] + 24 * 3600)
    assert engine.evaluate(one_observation(), now=now[0] + 7201) == []
    assert engine.evaluate(one_observation(), now=now[0] + 24 * 3600 + 1)[0]['event'] == 'repeat'


def test_resolution_needs_two_healthy_samples_and_sends_once():
    store, now = FakeStore(), [1000.0]
    engine = m.AlertEngine(store=store, clock=lambda: now[0])
    engine.evaluate(one_observation(), now=now[0])
    engine.evaluate(one_observation(), now=now[0] + 30)
    assert engine.evaluate([], now=now[0] + 60) == []
    events = engine.evaluate([], now=now[0] + 90)
    assert [event['event'] for event in events] == ['resolved']
    assert engine.evaluate([], now=now[0] + 120) == []
    assert [event['event'] for event in store.events][-1] == 'resolved'


def test_different_sites_are_separate_fingerprints():
    store, now = FakeStore(), [1000.0]
    engine = m.AlertEngine(store=store, clock=lambda: now[0])
    observations = [m.observation('tls_expiry', 'site', 'warning', 10, 14, 'TLS', 'site-a'),
                    m.observation('tls_expiry', 'site', 'warning', 10, 14, 'TLS', 'site-b')]
    engine.evaluate(observations, now=now[0])
    events = engine.evaluate(observations, now=now[0] + 30)
    assert len(events) == 2
    assert len(engine.open) == 2


def test_store_variables_are_validated_and_bounded(tmp_path):
    store = m.AlertStore(psql='/bin/false', state_dir=tmp_path)
    event = {'event': 'opened', 'fingerprint': 'c' * 16,
             'alert': {'rule': 'disk_used; drop table users', 'severity': 'critical',
                       'scope': 'host', 'site_id': 'bad site;--', 'summary': 'x' * 400,
                       'detail': {'path': '/tmp'}, 'value': 90, 'threshold': 85}}
    variables = store._variables(event, 1000)
    assert variables['rule'] == 'unknown_rule'
    assert variables['sid'] == ''
    assert len(variables['summary']) == 300
    assert len(variables['detail']) <= m.DETAIL_CAP
    assert variables['fp'] == 'c' * 16


def test_failed_store_spools_events_and_never_raises(tmp_path):
    store = m.AlertStore(psql='/bin/false', state_dir=tmp_path)
    events = [{'event': 'opened', 'fingerprint': 'd' * 16,
               'alert': {'rule': 'disk_used', 'severity': 'warning', 'scope': 'host',
                         'summary': 'x'}}]
    assert store.apply(events, now=1000) is False
    assert (tmp_path / 'outbox.jsonl').exists()


# --- failed systemd units (2026-11-25: a failing nightly backup raised nothing)

def test_parse_failed_units_reads_plain_listing():
    text = ('cloudpanel-backup.service    loaded failed failed CloudPanel backup run\n'
            'logrotate.service            loaded failed failed Rotate log files\n'
            '\n  junk line\n')
    assert m.parse_failed_units(text) == ['cloudpanel-backup.service', 'logrotate.service']


def test_failed_units_raise_one_alert_each_platform_critical():
    found = m.observations_from({'failed_units': ['cloudpanel-backup.service',
                                                  'logrotate.service']})
    rows = {o['detail']['unit']: o for o in found if o['rule'] == 'systemd_failure'}
    assert rows['cloudpanel-backup.service']['severity'] == 'critical'
    assert rows['logrotate.service']['severity'] == 'warning'
    assert rows['cloudpanel-backup.service']['fingerprint'] != rows['logrotate.service']['fingerprint']
    again = m.observations_from({'failed_units': ['cloudpanel-backup.service']})
    assert again[0]['fingerprint'] == rows['cloudpanel-backup.service']['fingerprint']
    assert not [o for o in m.observations_from({'failed_units': []})
                if o['rule'] == 'systemd_failure']


def test_unit_retried_by_its_timer_stays_failed_until_it_succeeds():
    # cp1 2026-12-23: a 5-minute timer kept failing and each sample that hit the
    # retry closed the alert, so one fault became ten alerts.
    retry = 'cloudpanel-logstats.service loaded activating start Aggregate logs\n'
    unit = ['cloudpanel-logstats.service']
    assert m.parse_failed_units(retry, unit) == unit
    assert m.parse_failed_units(retry) == []          # a normal start is no failure
    assert m.parse_failed_units('', unit) == []       # finished: recovered


# --- clock drift (a resumed VM once drifted 6164 s) -------------------------

CHRONY_OK = ('Reference ID    : C21BDE05 (194.27.222.5)\nStratum         : 2\n'
             'System time     : 0.000004373 seconds fast of NTP time\n'
             'Leap status     : Normal\n')


def test_parse_chrony_tracking_signs_offset():
    assert m.parse_chrony_tracking(CHRONY_OK) == {'offset': 0.000004373, 'synced': True}
    slow = CHRONY_OK.replace('0.000004373 seconds fast', '6164.250000000 seconds slow')
    assert m.parse_chrony_tracking(slow)['offset'] == -6164.25
    unsynced = CHRONY_OK.replace('Leap status     : Normal', 'Leap status     : Not synchronised')
    assert m.parse_chrony_tracking(unsynced)['synced'] is False
    assert m.parse_chrony_tracking('garbage') is None


def test_clock_rules_warn_then_critical():
    def rules(clock):
        return {o['rule']: o['severity'] for o in m.observations_from({'clock': clock})
                if o['rule'].startswith('clock_')}
    assert rules({'offset': 0.2, 'synced': True}) == {}
    assert rules({'offset': -2.0, 'synced': True}) == {'clock_drift': 'warning'}
    assert rules({'offset': -6164.25, 'synced': True}) == {'clock_drift': 'critical'}
    assert rules({'offset': 0.0, 'synced': False}) == {'clock_unsynced': 'warning'}


def test_deploy_makes_chrony_step_any_large_offset():
    deploy = (Path(__file__).resolve().parents[3] / 'ops' / 'deploy-control-api.sh').read_text()
    assert "sed -i 's/^makestep 1 3$/makestep 1 -1/' /etc/chrony/chrony.conf" in deploy


def test_timer_without_a_next_run_is_an_alert(monkeypatch):
    listing = ('cloudpanel-webmail-acme.timer loaded active elapsed Renew\n'
               'apt-daily.timer loaded active elapsed Apt\n')
    monkeypatch.setattr(m.subprocess, 'run', lambda *a, **k: type(
        'R', (), {'returncode': 0, 'stdout': listing})())
    assert m.stalled_timers() == ['cloudpanel-webmail-acme.timer']
    found = [o for o in m.observations_from({'stalled_timers': ['cloudpanel-webmail-acme.timer']})
             if o['rule'] == 'systemd_failure']
    assert len(found) == 1 and found[0]['severity'] == 'critical'
