"""Site availability: collector probes, site_down rule, uptime math, mail routing."""
import importlib.machinery
import importlib.util
import json
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from test_monitoring_metrics import m
import uptime_api

ROOT = Path(__file__).resolve().parents[3]


def load_collector():
    loader = importlib.machinery.SourceFileLoader('cloudpanel_metrics_collect_uptime',
                                                  str(ROOT / 'ops' / 'cloudpanel-metrics-collect'))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


c = load_collector()


# ------------------------------------------------------------ collector
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        return

    def do_GET(self):  # noqa: N802
        Handler.seen.append((self.path, self.headers.get('Host')))
        code = Handler.codes.get(self.headers.get('Host'), 200)
        if code == 'hang':
            time.sleep(2)
            code = 200
        self.send_response(code)
        self.send_header('Location', 'https://elsewhere.invalid/')
        self.send_header('Content-Length', '4')
        self.end_headers()
        self.wfile.write(b'body')


Handler.seen = []
Handler.codes = {'down.example': 502, 'missing.example': 404, 'auth.example': 401,
                 'moved.example': 301, 'slow.example': 'hang'}


@pytest.fixture(scope='module')
def server():
    httpd = HTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()


def target(domain, port, mode='http'):
    return {'site_id': 's-' + domain.split('.')[0], 'domain': domain, 'kind': 'php',
            'mode': mode, 'port': port}


def test_probe_classification_over_loopback(server):
    ok = c.probe_site(target('ok.example', server))
    assert ok['up'] is True and ok['status'] == 200 and ok['error'] is None
    down = c.probe_site(target('down.example', server))
    assert down == dict(down, up=False, status=502, error='http_5xx')
    for domain, code in (('missing.example', 404), ('auth.example', 401), ('moved.example', 301)):
        result = c.probe_site(target(domain, server))
        assert result['up'] is True and result['status'] == code
    # Host header carries the domain; the redirect is not followed.
    assert ('/', 'moved.example') in Handler.seen
    assert not any('elsewhere' in str(host) for _path, host in Handler.seen)


def test_probe_timeout_refused_and_tls_are_down(server):
    slow = c.probe_site(target('slow.example', server), timeout=0.3)
    assert slow['up'] is False and slow['error'] == 'timeout'
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()
    refused = c.probe_site(target('gone.example', port))
    assert refused['up'] is False and refused['error'] == 'refused'
    # TLS handshake against a plain HTTP server fails as a TLS error.
    tls = c.probe_site(target('ok.example', server, mode='https'), timeout=2)
    assert tls['up'] is False and tls['error'] in ('tls', 'protocol')


def test_classify_pure():
    assert c.classify_probe(200) == (True, None)
    assert c.classify_probe(404) == (True, None)
    assert c.classify_probe(503) == (False, 'http_5xx')
    assert c.classify_probe(None, 'timeout') == (False, 'timeout')
    assert c.classify_exception(TimeoutError(), True) == 'timeout'
    assert c.classify_exception(ConnectionRefusedError(), False) == 'refused'
    assert c.classify_exception(OSError(), False) == 'connect'


@pytest.mark.parametrize('value,ok', [
    ('acmehost.example', True), ('api.node.acmehost.example', True), ('a-b.co', True),
    ('Acmehost.example', False), ('localhost', False), ('127.0.0.1', False), ('-bad.com', False),
    ('bad-.com', False), ('a..com', False), ('x.com/evil', False), ('x.com:80', False),
    ('x.com\n', False), ('', False), (None, False), ('a' * 64 + '.com', False),
])
def test_domain_validation(value, ok):
    assert c.valid_domain(value) is ok


def test_plan_skips_suspended_stopped_and_invalid(tmp_path):
    rows = [
        {'id': 'a1', 'domain': 'php.example', 'kind': 'php', 'suspended': False},
        {'id': 'a4', 'domain': 'held.example', 'kind': 'php', 'suspended': True},
        {'id': 'a5', 'domain': 'bad domain', 'kind': 'php', 'suspended': False},
        {'id': '../x', 'domain': 'ok2.example', 'kind': 'php', 'suspended': False},
        {'id': 'a8', 'domain': 'plain.example', 'kind': 'php', 'suspended': False},
        {'id': 'a9', 'domain': 'app.example', 'kind': 'node', 'suspended': False, 'stopped': False},
        {'id': 'b1', 'domain': 'stopped.example', 'kind': 'python', 'suspended': False, 'stopped': True},
    ]
    targets, skipped = c.plan_probes(rows, has_tls=lambda d: d != 'plain.example')
    assert {t['site_id']: (t['mode'], t['port']) for t in targets} == {
        'a1': ('https', 443), 'a8': ('http', 80), 'a9': ('https', 443)}
    assert {s['site_id']: s['skipped'] for s in skipped} == {'a4': 'suspended', 'b1': 'stopped'}


def test_vhost_tls(tmp_path):
    (tmp_path / 'tls.example.conf').write_text('server {\n  listen 443 ssl;\n}\n')
    (tmp_path / 'plain.example.conf').write_text('server {\n  listen 80;\n}\n')
    assert c.vhost_has_tls('tls.example', tmp_path) is True
    assert c.vhost_has_tls('plain.example', tmp_path) is False


def test_collect_uptime_carries_streaks_and_never_probes_skipped():
    rows = [{'id': 'a1', 'domain': 'one.example', 'kind': 'php', 'suspended': False},
            {'id': 'a2', 'domain': 'two.example', 'kind': 'node', 'suspended': False, 'stopped': True}]
    probed = []

    def probe(t):
        probed.append(t['domain'])
        return {'up': False, 'status': 502, 'error': 'http_5xx', 'ms': 3}

    first = c.collect_uptime(fetch=lambda: rows, has_tls=lambda d: True, probe=probe, previous={})
    one = {s['site_id']: s for s in first['sites']}
    assert first['ok'] and one['a1']['fail_streak'] == 1 and one['a1']['ok_streak'] == 0
    assert one['a2']['skipped'] == 'stopped' and one['a2']['up'] is None
    assert probed == ['one.example']
    second = c.collect_uptime(fetch=lambda: rows, has_tls=lambda d: True, probe=probe,
                              previous=one)
    assert {s['site_id']: s for s in second['sites']}['a1']['fail_streak'] == 2
    healthy = c.collect_uptime(fetch=lambda: rows, has_tls=lambda d: True,
                               probe=lambda t: {'up': True, 'status': 200, 'error': None, 'ms': 1},
                               previous={s['site_id']: s for s in second['sites']})
    entry = {s['site_id']: s for s in healthy['sites']}['a1']
    assert entry['fail_streak'] == 0 and entry['ok_streak'] == 1
    text = json.dumps(healthy)
    assert 'body' not in text


def test_collect_uptime_budget_keeps_previous_and_db_failure_is_not_ok():
    rows = [{'id': 'a1', 'domain': 'one.example', 'kind': 'php', 'suspended': False}]
    before = {'a1': {'site_id': 'a1', 'up': False, 'status': 502, 'error': 'http_5xx',
                     'fail_streak': 3, 'ok_streak': 0, 'checked_at': '2026-12-16T00:00:00Z'}}

    def slow(_t):
        time.sleep(0.5)
        return {'up': True, 'status': 200, 'error': None, 'ms': 1}
    result = c.collect_uptime(fetch=lambda: rows, has_tls=lambda d: True, probe=slow,
                              previous=before, budget=0.05)
    entry = result['sites'][0]
    assert entry['skipped'] == 'budget' and entry['fail_streak'] == 3 and result['budget_skipped'] == 1

    def boom():
        raise RuntimeError('psql down')
    assert c.collect_uptime(fetch=boom)['ok'] is False


# -------------------------------------------------------------- exporter
def snapshot(fail=0, ok=0, up=None, skipped=None, status=502, error='http_5xx'):
    up = (fail == 0) if up is None else up
    return {'collected_at': '2026-12-16T00:00:00Z', 'ok': True, 'sites': [
        {'site_id': 'site-1', 'domain': 'acmehost.example', 'up': None if skipped else up,
         'status': None if up else status, 'error': None if up else error, 'ms': 12,
         'mode': 'https', 'checked_at': '2026-12-16T00:00:00Z', 'skipped': skipped,
         'fail_streak': fail, 'ok_streak': ok}]}


def evaluate(engine, data, age=10, open_ids=None, now=0):
    signals = {'uptime': m.parse_uptime_snapshot(data, age),
               'site_down_open': open_ids if open_ids is not None else [
                   s['site_id'] for s in engine.open.values() if s['rule'] == 'site_down']}
    return engine.evaluate(m.observations_from(signals), now=now)


def make_engine():
    return m.AlertEngine(clock=lambda: 1000.0, flap=m.FlapDetector(state_path=None),
                         suppressions=m.Suppressions(path='/nonexistent/suppressions.json'))


def test_site_down_opens_after_two_failures_and_resolves_after_two_healthy():
    engine = make_engine()
    assert evaluate(engine, snapshot(fail=1, ok=0), now=1000) == []
    events = evaluate(engine, snapshot(fail=2, ok=0), now=1060)
    assert [e['event'] for e in events] == ['opened']
    alert = events[0]['alert']
    assert alert['rule'] == 'site_down' and alert['severity'] == 'critical'
    assert alert['scope'] == 'site' and alert['site_id'] == 'site-1'
    assert alert['summary'] == 'acmehost.example yanıt vermiyor (HTTP 502).'
    assert alert['detail']['domain'] == 'acmehost.example' and alert['detail']['status'] == 502
    # one healthy probe holds the alert open; the second resolves it
    assert evaluate(engine, snapshot(fail=0, ok=1), now=1120) == []
    assert evaluate(engine, snapshot(fail=0, ok=1), now=1150) == []
    events = evaluate(engine, snapshot(fail=0, ok=2), now=1180)
    assert [e['event'] for e in events] == ['resolved']


def test_site_down_single_blip_never_opens_and_reason_text():
    engine = make_engine()
    for now in (0, 30, 60):
        assert evaluate(engine, snapshot(fail=1), now=now) == []
    assert evaluate(engine, snapshot(fail=0, ok=1), now=90) == []
    assert not engine.open
    events = evaluate(engine, snapshot(fail=2, error='timeout', status=None), now=120)
    assert events[0]['alert']['summary'] == 'acmehost.example yanıt vermiyor (zaman aşımı).'


def test_stale_or_failed_snapshot_neither_opens_nor_resolves():
    engine = make_engine()
    # a stale file full of failures does not open
    assert evaluate(engine, snapshot(fail=5), age=400, now=0) == []
    assert not engine.open
    evaluate(engine, snapshot(fail=2), now=30)
    assert engine.open
    # stale healthy file, missing file and a failed site query hold it open
    for now, data, age in ((60, snapshot(ok=5), 400), (90, None, None), (120, None, None),
                           (150, {'ok': False, 'sites': []}, 5)):
        assert evaluate(engine, data, age=age, now=now) == []
        assert engine.open
    assert [e['event'] for e in evaluate(engine, snapshot(ok=2), now=180)] == ['resolved']


def test_flapping_is_tracked_per_site():
    engine = make_engine()
    source = m.flap_source('site_down', 'site-1')
    assert source == 'site_down.site-1' and m.flap_source('disk_used', 'x') == 'disk_used'
    for now in (0, 10, 20, 30):
        engine.flap.record_cycle(source, now=now)
    assert engine.flap.is_suppressed(source, now=40)
    data = snapshot(fail=2)
    other = dict(data['sites'][0], site_id='site-2', domain='ornek.com.tr')
    data['sites'].append(other)
    events = evaluate(engine, data, now=40) + evaluate(engine, data, now=70)
    opened = sorted(e['alert']['site_id'] for e in events
                    if e['event'] == 'opened' and e['alert']['rule'] == 'site_down')
    assert opened == ['site-2']
    flapping = [s for s in engine.open.values() if s['rule'] == 'alert_flapping']
    assert flapping and flapping[0]['site_id'] == 'site-1'


@pytest.mark.parametrize('why', ['suspended', 'stopped'])
def test_skipped_site_has_no_site_down_observation(why):
    found = m.observations_from({'uptime': m.parse_uptime_snapshot(snapshot(skipped=why), 5)})
    assert not [o for o in found if o['rule'] == 'site_down']


def test_parse_uptime_rejects_bad_fields():
    data = snapshot(fail=2)
    data['sites'].append({'site_id': '../../etc', 'domain': 'x.example', 'up': False})
    data['sites'].append({'site_id': 'ok', 'domain': 'EVIL DOMAIN', 'up': False})
    data['sites'][0]['error'] = 'Traceback (most recent call)'
    parsed = m.parse_uptime_snapshot(data, 5)
    assert [s['site_id'] for s in parsed['sites']] == ['site-1']
    assert parsed['sites'][0]['error'] is None


# ------------------------------------------------------------ uptime math
T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


def h(hours):
    return T0 + timedelta(hours=hours)


def test_uptime_percent_overlap_open_and_creation_bound():
    end = h(100)
    # two overlapping alerts (10-12, 11-13) count once: 3 h out of 100 h
    percent, down = uptime_api.uptime_percent([(h(10), h(12)), (h(11), h(13))], T0, end)
    assert down == 3 * 3600 and percent == 97.0
    # an open alert runs to "now"
    percent, down = uptime_api.uptime_percent([(h(90), None)], T0, end)
    assert down == 10 * 3600 and percent == 90.0
    # an alert that started before the window is clipped to it
    _, down = uptime_api.uptime_percent([(T0 - timedelta(hours=5), h(1))], T0, end)
    assert down == 3600
    # the site existed only for the last 50 h: the window starts at creation
    percent, down = uptime_api.uptime_percent([(h(40), h(60))], T0, end, created_at=h(50))
    assert down == 10 * 3600 and percent == 80.0
    assert uptime_api.uptime_percent([], T0, end) == (100.0, 0.0)
    assert uptime_api.uptime_percent([], T0, end, created_at=h(200)) == (None, 0.0)


def test_current_status_order():
    ready = {'state': 'ready', 'suspended': False}
    assert uptime_api.current_status(dict(ready, suspended=True), {'up': True}, True) == 'suspended'
    assert uptime_api.current_status(ready, {'up': True}, True) == 'down'
    assert uptime_api.current_status(ready, {'up': True}, False) == 'up'
    assert uptime_api.current_status(ready, {'up': False}, False) == 'failing'
    assert uptime_api.current_status(ready, {}, False) == 'unknown'
    assert uptime_api.current_status(ready, {'up': None, 'skipped': 'stopped'}, False) == 'stopped'


def test_read_snapshot_ignores_stale(tmp_path):
    path = tmp_path / 'uptime.json'
    path.write_text(json.dumps(snapshot(fail=0, ok=3)))
    fresh = uptime_api.read_snapshot(str(path))
    assert fresh['site-1']['up'] is True
    assert uptime_api.read_snapshot(str(path), clock=lambda: time.time() + 600) == {}
    assert uptime_api.read_snapshot(str(tmp_path / 'none.json')) == {}


# ------------------------------------------------------------ notifications
def test_site_down_excluded_from_customer_mail_and_operator_template():
    import mail_templates
    import notifications
    assert 'site_down' in notifications.CUSTOMER_MAIL_EXCLUDED_RULES
    assert 'disk_quota' in notifications.CUSTOMER_MAIL_EXCLUDED_RULES
    rendered = mail_templates.render('alert_critical', {'alert': {
        'rule': 'site_down', 'scope': 'site', 'domain': 'acmehost.example',
        'summary': 'acmehost.example yanıt vermiyor (HTTP 502).',
        'detail': {'status': 502, 'error': 'http_5xx'}, 'opened_at': '2026-12-16T10:00:00Z'}})
    assert rendered['subject'] == 'Site yanıt vermiyor: acmehost.example yanıt vermiyor (HTTP 502).'
    assert '502' in rendered['text'] and 'Eşik' not in rendered['text']


def test_service_reads_snapshot_gauge_and_stale_marker(tmp_path):
    (tmp_path / 'uptime.json').write_text(json.dumps(snapshot(fail=2)))
    service = m.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path, disable_db=True,
                               disable_control_api=True, enable_alerts=False)
    stale = []
    service._collect_uptime(stale, 1000.0)
    assert service.signals['uptime']['fresh'] is True and not stale
    assert 'site_http_up{site="site-1"} 0' in service.prometheus()
    old = time.time() - 600
    import os
    os.utime(tmp_path / 'uptime.json', (old, old))
    service._collect_uptime(stale, 1060.0)
    assert service.signals['uptime']['fresh'] is False
    assert stale and stale[0]['name'] == 'uptime'
    assert 'site_http_up' not in service.prometheus()


def test_every_job_name_of_the_page_has_a_name_in_the_task_bar():
    import re
    import ui_api
    page = (Path(__file__).resolve().parents[1] / 'static' / 'app.js').read_text()
    line = next(row for row in page.splitlines() if row.startswith('const operations='))
    names = dict((key or bare, text) for key, bare, text in re.findall(r"(?:'([a-z-]+)'|\b([a-z]+)):N_\('([^']+)'\)", line))
    assert len(names) >= 20 and names == ui_api.OPERATION_LABELS


def test_the_read_only_role_may_read_every_table_of_the_site_list():
    """The list is read as "cloudpanel-metrics": a table without a grant stops every outage alert."""
    import re
    deploy = (Path(__file__).resolve().parents[3] / 'ops' / 'deploy-control-api.sh').read_text()
    granted = set()
    for tables in re.findall(r'GRANT SELECT(?: \([a-z_,]+\))? ON ([a-z_,]+) TO "cloudpanel-metrics";', deploy):
        granted |= set(tables.split(','))
    used = set(re.findall(r'(?:FROM|JOIN) ([a-z_]+)', c.UPTIME_SITES_SQL))
    assert used == {'domains', 'sites', 'site_node_apps', 'site_python_apps', 'site_dotnet_apps', 'docker_apps'} and used <= granted
