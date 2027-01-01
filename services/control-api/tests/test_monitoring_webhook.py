"""Generic webhook channel: config, HMAC, retries, breaker, routing, API gate."""
import hashlib
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

import monitoring_api
from test_monitoring_metrics import m


class Handler(BaseHTTPRequestHandler):
    calls = []
    responses = {}

    def log_message(self, *_args):
        return

    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length)
        Handler.calls.append({
            'path': self.path,
            'body': body,
            'headers': {key: value for key, value in self.headers.items()},
        })
        code = Handler.responses.get(self.path, 200)
        if self.path == '/fail' and len(Handler.calls) < 3:
            code = 500
        if self.path == '/rate' and len(Handler.calls) < 3:
            code = 429
        self.send_response(code)
        if code == 302:
            self.send_header('Location', '/ok')
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')


@pytest.fixture
def sink():
    Handler.calls = []
    Handler.responses = {'/bad': 400, '/redirect': 302}
    server = HTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield 'http://127.0.0.1:%d' % server.server_address[1]
    server.shutdown()
    server.server_close()


def write_config(tmp_path, url, secret='s3cret', mode=0o600, extra=None, name='hook.json'):
    path = tmp_path / name
    data = {'version': 1, 'url': url, 'secret': secret, 'backoff': [0, 0, 0],
            'retries': 3}
    data.update(extra or {})
    path.write_text(json.dumps(data))
    path.chmod(mode)
    return path


def event(kind='opened', rule='disk_used', severity='critical'):
    return {'version': 1, 'event': kind,
            'alert': {'id': 'a' * 16, 'fingerprint': 'a' * 16, 'rule': rule,
                      'severity': severity, 'scope': 'host', 'site_id': None,
                      'summary': 'Disk kritik', 'value': 96.0, 'threshold': 95.0,
                      'opened_at': '2026-11-20T00:00:00Z',
                      'last_seen': '2026-11-20T00:01:00Z'}}


# ------------------------------------------------------------------- payload
def test_payload_has_severity_source_title_and_links():
    payload = m.build_payload(event('resolved'), 'https://panel.example')
    assert payload['severity'] == 'critical'
    assert payload['source'] == 'disk_used'
    assert payload['title'] == 'Disk kritik'
    assert payload['status'] == 'resolved'
    assert payload['links']['panel'] == 'https://panel.example/admin/alerts'
    assert payload['links']['alert'].startswith('https://panel.example/admin/alerts?')


def test_payload_links_are_relative_without_base_url():
    payload = m.build_payload(event())
    assert payload['links']['panel'] == '/admin/alerts'
    assert payload['links']['alert'] == '/admin/alerts?fingerprint=' + 'a' * 16


def test_payload_never_contains_config_or_credentials():
    text = json.dumps(m.build_payload(event()))
    for forbidden in ('s3cret', 'secret', 'password', 'token', 'authorization'):
        assert forbidden not in text.lower()


def test_delivered_body_matches_the_generic_payload(tmp_path, sink):
    path = write_config(tmp_path, sink + '/ok')
    webhook = m.Webhook(config_path=path)
    payload = m.build_payload(event(), 'https://panel.example')
    result = webhook.deliver(payload)
    assert result['ok'] is True and result['status'] == 200
    assert json.loads(Handler.calls[0]['body']) == payload


# ---------------------------------------------------------------------- HMAC
def test_signature_is_hmac_sha256_of_the_body(tmp_path, sink):
    path = write_config(tmp_path, sink + '/ok', secret='topsecret')
    assert m.Webhook(config_path=path).deliver(m.build_payload(event()))['ok']
    call = Handler.calls[0]
    expected = hmac.new(b'topsecret', call['body'], hashlib.sha256).hexdigest()
    assert call['headers']['X-CloudPanel-Signature'] == 'sha256=' + expected
    assert call['headers']['X-CloudPanel-Timestamp'].isdigit()
    assert call['headers']['X-CloudPanel-Event'] == 'opened'


def test_no_signature_without_a_secret(tmp_path, sink):
    path = write_config(tmp_path, sink + '/ok', secret='')
    assert m.Webhook(config_path=path).deliver(m.build_payload(event()))['ok']
    assert 'X-CloudPanel-Signature' not in Handler.calls[0]['headers']


def test_custom_headers_are_sent(tmp_path, sink):
    path = write_config(tmp_path, sink + '/ok', extra={'headers': {'X-Env': 'test'}})
    assert m.Webhook(config_path=path).deliver(m.build_payload(event()))['ok']
    assert Handler.calls[0]['headers']['X-Env'] == 'test'


def test_reserved_headers_cannot_be_overridden(tmp_path, sink):
    path = write_config(tmp_path, sink + '/ok', extra={
        'headers': {'Content-Type': 'text/plain', 'X-CloudPanel-Signature': 'sha256=bad'}})
    assert m.Webhook(config_path=path).deliver(m.build_payload(event()))['ok']
    call = Handler.calls[0]
    assert call['headers']['Content-Type'] == 'application/json'
    assert call['headers']['X-CloudPanel-Signature'] != 'sha256=bad'


def test_unsafe_header_names_are_dropped():
    headers = m._safe_headers({'Good-Header': 'ok', 'Bad Header': 'x',
                               'X-Long': 'y' * 513, 'NonStr': 5})
    assert headers == {'Good-Header': 'ok'}


# -------------------------------------------------------------------- config
def test_config_requires_0600(tmp_path, sink):
    path = write_config(tmp_path, sink + '/ok', mode=0o644)
    assert m.Webhook(config_path=path).config() is None


def test_config_rejects_symlinks(tmp_path, sink):
    target = write_config(tmp_path, sink + '/ok', name='real.json')
    link = tmp_path / 'link.json'
    link.symlink_to(target)
    assert m.Webhook(config_path=link).config() is None


def test_config_rejects_foreign_owner(tmp_path, sink, monkeypatch):
    path = write_config(tmp_path, sink + '/ok')
    real_uid = os.geteuid()
    monkeypatch.setattr(m.os, 'geteuid', lambda: real_uid + 1)
    assert m.Webhook(config_path=path, require_owner=True).config() is None
    monkeypatch.undo()
    assert m.Webhook(config_path=path, require_owner=True).config() is not None


def test_config_rejects_non_http_urls(tmp_path):
    path = write_config(tmp_path, 'file:///etc/passwd')
    assert m.Webhook(config_path=path).config() is None


def test_config_rejects_oversized_and_invalid_json(tmp_path):
    big = tmp_path / 'big.json'
    big.write_text('x' * 40000)
    big.chmod(0o600)
    assert m.Webhook(config_path=big).config() is None
    broken = tmp_path / 'broken.json'
    broken.write_text('{nope')
    broken.chmod(0o600)
    assert m.Webhook(config_path=broken).config() is None


def test_missing_config_is_not_configured(tmp_path):
    assert m.Webhook(config_path=tmp_path / 'absent.json').config() is None
    result = m.Webhook(config_path=tmp_path / 'absent.json').deliver({'x': 1})
    assert result['ok'] is False and result['error'] == 'not_configured'


def test_disabled_config_sends_nothing(tmp_path, sink):
    path = write_config(tmp_path, sink + '/ok', extra={'enabled': False})
    webhook = m.Webhook(config_path=path)
    result = webhook.deliver(m.build_payload(event()))
    assert result == {'ok': False, 'status': None, 'attempts': 0,
                      'error': 'disabled', 'target': 'webhook'}
    assert Handler.calls == []


def test_timeout_and_retries_are_bounded(tmp_path, sink):
    path = write_config(tmp_path, sink + '/ok',
                        extra={'timeout': 999, 'retries': 99})
    config = m.Webhook(config_path=path).config()
    assert config['timeout'] == 30.0
    assert config['attempts'] == 5


# ------------------------------------------------------------ retry behaviour
def test_retries_a_5xx_then_succeeds(tmp_path, sink):
    path = write_config(tmp_path, sink + '/fail')
    result = m.Webhook(config_path=path).deliver(m.build_payload(event()))
    assert result['ok'] is True
    assert result['attempts'] == 3
    assert len(Handler.calls) == 3


def test_does_not_retry_a_400(tmp_path, sink):
    path = write_config(tmp_path, sink + '/bad')
    result = m.Webhook(config_path=path).deliver(m.build_payload(event()))
    assert result['ok'] is False and result['error'] == 'http_400'
    assert result['attempts'] == 1
    assert len(Handler.calls) == 1


def test_retries_a_429(tmp_path, sink):
    path = write_config(tmp_path, sink + '/rate')
    result = m.Webhook(config_path=path).deliver(m.build_payload(event()))
    assert result['ok'] is True and result['attempts'] == 3


def test_redirect_is_not_followed(tmp_path, sink):
    path = write_config(tmp_path, sink + '/redirect')
    result = m.Webhook(config_path=path).deliver(m.build_payload(event()))
    assert result['ok'] is False
    assert all(call['path'] == '/redirect' for call in Handler.calls)


def test_connection_error_is_reported_not_raised(tmp_path):
    path = write_config(tmp_path, 'http://127.0.0.1:1/hook',
                        extra={'retries': 1})
    result = m.Webhook(config_path=path).deliver(m.build_payload(event()))
    assert result['ok'] is False and result['attempts'] == 1
    assert result['error'] in ('connectionrefusederror', 'oserror')


# ------------------------------------------------------------ circuit breaker
def test_circuit_breaker_opens_after_three_failed_deliveries(tmp_path, sink):
    now = [1000.0]
    path = write_config(tmp_path, sink + '/bad', extra={'retries': 1})
    webhook = m.Webhook(config_path=path, clock=lambda: now[0])
    for _ in range(3):
        assert webhook.deliver(m.build_payload(event()))['error'] == 'http_400'
    before = len(Handler.calls)
    result = webhook.deliver(m.build_payload(event()))
    assert result['error'] == 'circuit_open'
    assert len(Handler.calls) == before


def test_circuit_breaker_recovers_after_cooldown(tmp_path, sink):
    now = [1000.0]
    path = write_config(tmp_path, sink + '/bad', extra={'retries': 1})
    webhook = m.Webhook(config_path=path, clock=lambda: now[0])
    for _ in range(3):
        webhook.deliver(m.build_payload(event()))
    assert webhook.deliver(m.build_payload(event()))['error'] == 'circuit_open'
    now[0] += 301
    assert webhook.deliver(m.build_payload(event()))['error'] == 'http_400'
    assert len(Handler.calls) == 4


def test_success_clears_the_breaker(tmp_path, sink):
    now = [1000.0]
    path = write_config(tmp_path, sink + '/bad', extra={'retries': 1})
    webhook = m.Webhook(config_path=path, clock=lambda: now[0])
    for _ in range(2):
        webhook.deliver(m.build_payload(event()))
    assert webhook.breaker.allow('webhook')
    webhook.breaker.success('webhook')
    assert webhook.deliver(m.build_payload(event()))['error'] == 'http_400'


# -------------------------------------------------------------------- routing
def routing_config(**routes):
    return {'routes': m.normalize_routes(routes)}


def test_routing_panel_is_always_on():
    config = routing_config(webhook={'enabled': False}, email={'enabled': False})
    assert m.route_channels(config, event())['panel'] is True
    assert m.route_channels({'routes': {}}, event())['panel'] is True


def test_routing_default_is_webhook_on_and_email_off():
    channels = m.route_channels({'routes': m.normalize_routes(None)}, event())
    assert channels == {'panel': True, 'webhook': True, 'email': False}


def test_routing_rule_override_disables_one_source():
    config = routing_config(webhook={'rules': {'control_api_latency': {'enabled': False}}})
    assert m.route_channels(config, event(rule='control_api_latency'))['webhook'] is False
    assert m.route_channels(config, event(rule='disk_used'))['webhook'] is True


def test_routing_per_severity_minimum():
    config = routing_config(webhook={'min_severity': 'critical'})
    assert m.route_channels(config, event(severity='warning'))['webhook'] is False
    assert m.route_channels(config, event(severity='critical'))['webhook'] is True


def test_routing_email_can_be_enabled_for_critical_only():
    config = routing_config(email={'enabled': True, 'min_severity': 'critical'})
    assert m.route_channels(config, event(severity='critical'))['email'] is True
    assert m.route_channels(config, event(severity='warning'))['email'] is False


def test_repeat_events_never_reach_webhook_or_email():
    config = routing_config(webhook={'enabled': True}, email={'enabled': True})
    channels = m.route_channels(config, event(kind='repeat'))
    assert channels['webhook'] is False and channels['email'] is False


# ----------------------------------------------------------------- dispatcher
def test_dispatcher_sends_open_and_resolve_once(tmp_path, sink):
    path = write_config(tmp_path, sink + '/ok')
    dispatcher = m.Dispatcher(m.Webhook(config_path=path))
    dispatcher.start()
    assert dispatcher.enqueue(event('opened')) is True
    assert dispatcher.enqueue(event('opened')) is True
    assert dispatcher.enqueue(event('resolved')) is True
    assert dispatcher.enqueue(event('repeat')) is False
    deadline = time.time() + 3
    while dispatcher.queue.unfinished_tasks and time.time() < deadline:
        time.sleep(0.01)
    assert len(Handler.calls) == 3
    assert [json.loads(call['body'])['event'] for call in Handler.calls] == \
        ['opened', 'opened', 'resolved']
    assert dispatcher.stats['sent'] == 3


def test_dispatcher_is_bounded_and_non_blocking(tmp_path, sink):
    path = write_config(tmp_path, sink + '/ok')
    dispatcher = m.Dispatcher(m.Webhook(config_path=path), queue_size=1)
    assert dispatcher.enqueue(event('opened')) is True
    assert dispatcher.enqueue(event('resolved')) is False
    assert dispatcher.stats['dropped'] == 1


def test_dispatcher_skips_delivery_when_webhook_is_unconfigured(tmp_path):
    dispatcher = m.Dispatcher(m.Webhook(config_path=tmp_path / 'absent.json'))
    assert dispatcher.enqueue(event()) is False
    assert dispatcher.queue.qsize() == 0


def test_dispatcher_email_hook_is_optional(tmp_path, sink):
    path = write_config(tmp_path, sink + '/ok', extra={
        'routes': {'email': {'enabled': True, 'min_severity': 'warning'}}})
    delivered = []

    def email_sender(payload):
        delivered.append(payload)
        return True

    dispatcher = m.Dispatcher(m.Webhook(config_path=path), email_sender=email_sender)
    dispatcher.start()
    dispatcher.enqueue(event())
    deadline = time.time() + 3
    while dispatcher.queue.unfinished_tasks and time.time() < deadline:
        time.sleep(0.01)
    assert len(delivered) == 1
    assert dispatcher.stats['emailed'] == 1


def test_test_send_reports_missing_config(tmp_path):
    result = m.Dispatcher(m.Webhook(config_path=tmp_path / 'absent.json')).test_send()
    assert result['ok'] is False and result['error'] == 'not_configured'


def test_test_send_uses_the_configured_endpoint(tmp_path, sink):
    path = write_config(tmp_path, sink + '/ok')
    result = m.Dispatcher(m.Webhook(config_path=path)).test_send()
    assert result['ok'] is True and result['target'] == 'webhook'
    body = json.loads(Handler.calls[0]['body'])
    assert body['test'] is True and body['rule'] == 'webhook_test'


def test_secrets_never_appear_in_results(tmp_path, sink):
    path = write_config(tmp_path, sink + '/bad', secret='hunter2', extra={'retries': 1})
    dispatcher = m.Dispatcher(m.Webhook(config_path=path))
    result = dispatcher.test_send()
    assert 'hunter2' not in json.dumps(result)


def test_redact_helper_never_returns_the_input():
    assert m.redact('hunter2') == '***'
    assert m.redact('') == ''
    assert m.redact(None) == '***'


# ------------------------------------------------------------------- API gate
def api_app(post_result=None, throttle=0, post_calls=None):
    app = FastAPI()

    def authenticate(request: Request):
        return {'id': 'u1', 'role': request.headers.get('x-role', 'superadmin')}

    def superadmin(user):
        if user.get('role') != 'superadmin':
            raise HTTPException(403, 'Superadmin only')

    def connect():
        raise AssertionError('no database in this test')

    calls = post_calls if post_calls is not None else []

    def post(url, timeout, body):
        calls.append({'url': url, 'timeout': timeout, 'body': body})
        return post_result

    monitoring_api.install_monitoring(
        app, connect, authenticate, superadmin,
        exporter_url='http://127.0.0.1:18081', fetch=lambda *a, **k: None,
        post=post, test_throttle=throttle)
    return app, calls


def test_test_webhook_is_superadmin_only():
    app, _ = api_app(post_result={'ok': True, 'status': 200, 'attempts': 1})
    with TestClient(app, client=('127.0.0.1', 50000)) as client:
        denied = client.post('/admin/alerts/test-webhook', headers={'x-role': 'reseller'})
        assert denied.status_code == 403
        allowed = client.post('/admin/alerts/test-webhook')
        assert allowed.status_code == 200 and allowed.json()['ok'] is True


def test_test_webhook_returns_safe_fields_only():
    app, calls = api_app(post_result={'ok': True, 'status': 200, 'attempts': 2,
                                      'error': None, 'url': 'http://internal',
                                      'secret': 'hunter2'})
    with TestClient(app, client=('127.0.0.1', 50000)) as client:
        body = client.post('/admin/alerts/test-webhook').json()
    assert set(body) == {'ok', 'status', 'attempts', 'error', 'target'}
    assert 'hunter2' not in json.dumps(body)
    assert calls[0]['url'].endswith('/internal/test-webhook')


def test_test_webhook_maps_exporter_down_to_503():
    app, _ = api_app(post_result=None)
    with TestClient(app, client=('127.0.0.1', 50000)) as client:
        response = client.post('/admin/alerts/test-webhook')
    assert response.status_code == 503


def test_test_webhook_sanitizes_unknown_error_text():
    app, _ = api_app(post_result={'ok': False, 'status': None, 'attempts': 1,
                                  'error': 'HTTP://leak?secret=x'})
    with TestClient(app, client=('127.0.0.1', 50000)) as client:
        body = client.post('/admin/alerts/test-webhook').json()
    assert body['error'] == 'unknown'


def test_test_webhook_is_rate_limited():
    app, _ = api_app(post_result={'ok': True, 'status': 200, 'attempts': 1},
                     throttle=60)
    with TestClient(app, client=('127.0.0.1', 50000)) as client:
        assert client.post('/admin/alerts/test-webhook').status_code == 200
        assert client.post('/admin/alerts/test-webhook').status_code == 429


# ------------------------------------------------------------ latency window
def test_internal_metrics_publish_sample_count_and_five_minute_window():
    app, _ = api_app(post_result=None)
    clock_values = [1000.0]

    def clock():
        return clock_values[0]

    monitoring_api.install_monitoring(
        app, lambda: None, lambda request: {'role': 'superadmin'},
        lambda user: None, exporter_url='http://127.0.0.1:18081',
        fetch=lambda *a, **k: None, post=lambda *a, **k: None, clock=clock)
    with TestClient(app, client=('127.0.0.1', 50000)) as client:
        for _ in range(30):
            client.get('/health')
            clock_values[0] += 1
        payload = client.get('/internal/metrics.json').json()
    latency = payload['latency']
    assert latency['window_seconds'] == monitoring_api.LATENCY_WINDOW_SECONDS
    assert latency['samples'] == 30
    assert latency['max'] >= latency['p95']


def test_percentile_of_a_single_sample_is_that_sample():
    assert monitoring_api._percentile([9.0], .95) == 9.0
    assert monitoring_api._percentile([], .95) == 0.0
