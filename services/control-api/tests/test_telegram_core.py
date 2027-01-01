"""Telegram channel without a database: validation, redaction, HTTP layer
(mocked, no network), retry/429 classification, flood plan, messages, root
helper and static wiring (sudoers, deploy, UI)."""
import io
import json
import os
import shutil
import subprocess
import sys
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import telegram

SERVICE = Path(__file__).resolve().parents[1]
ROOT = SERVICE.parents[1]
STATIC = SERVICE / 'static'
HELPER = ROOT / 'ops' / 'cloudpanel-telegram-secret'
JS = (STATIC / 'views' / 'notifications.js').read_text(encoding='utf-8')
API = (SERVICE / 'telegram_api.py').read_text(encoding='utf-8')
CORE = (SERVICE / 'telegram.py').read_text(encoding='utf-8')
MIGRATION = (SERVICE / 'migrations' / '064_telegram.sql').read_text(encoding='utf-8')

TOKEN = '123456789:' + 'AAHf3kD9x_Zq-7LmNoPqRsTuVwXyZ012345'


# ------------------------------------------------------------- validation

@pytest.mark.parametrize('value', [TOKEN, '12345:' + 'a' * 30, '123456789012:' + 'Z_-' * 21 + 'x'])
def test_token_format_accepts_botfather_tokens(value):
    assert telegram.valid_token(value)


@pytest.mark.parametrize('value', ['', 'abc', '1234:' + 'a' * 35, '123456789:' + 'a' * 29,
                                   '123456789:' + 'a' * 65, TOKEN + '\n', ' ' + TOKEN,
                                   '123456789:AAH f3kD9xZqLmNoPqRsTuVwXyZ0123456', None, 123])
def test_token_format_rejects_everything_else(value):
    assert not telegram.valid_token(value)


@pytest.mark.parametrize('value,expected', [('-1001234567890', '-1001234567890'), ('42', '42'),
                                            (' @katman_ops ', '@katman_ops')])
def test_chat_id_accepts_numbers_and_channel_names(value, expected):
    assert telegram.normalize_chat_id(value) == expected


@pytest.mark.parametrize('value', ['', '@abc', '@1channel', '12345678901234567890123', 'abc',
                                   '-', '@chan nel', '42\n43', '@' + 'a' * 40])
def test_chat_id_rejects_bad_values(value):
    with pytest.raises(ValueError):
        telegram.normalize_chat_id(value)


def test_redact_removes_token_urls_and_control_characters():
    text = 'boom https://api.telegram.org/bot%s/sendMessage bot%s %s\r\nx' % (TOKEN, TOKEN, TOKEN)
    out = telegram.redact(text, TOKEN)
    assert TOKEN not in out and TOKEN.split(':')[1] not in out
    assert 'api.telegram.org' not in out and '\n' not in out
    assert len(telegram.redact('x' * 1000)) == 200


# ------------------------------------------------------------- token file

def test_token_file_must_be_0600_and_status_never_reveals_it(tmp_path):
    env = tmp_path / 'telegram.env'
    assert telegram.token_status(env) == {'token_set': False, 'token_hint': None, 'code': 'token_missing'}
    env.write_text('TELEGRAM_BOT_TOKEN=' + TOKEN + '\n')
    env.chmod(0o644)
    assert telegram.token_status(env)['code'] == 'token_permissions'
    env.chmod(0o600)
    status = telegram.token_status(env)
    assert status == {'token_set': True, 'token_hint': '…' + TOKEN[-4:], 'code': None}
    assert TOKEN not in json.dumps(status) and TOKEN.split(':')[1] not in json.dumps(status)
    assert telegram.load_token(env) == TOKEN
    env.write_text('TELEGRAM_BOT_TOKEN=garbage\n')
    env.chmod(0o600)
    assert telegram.token_status(env)['code'] == 'token_invalid'


# ------------------------------------------------------------- HTTP layer

class FakeResponse(io.BytesIO):
    def __init__(self, status, payload):
        super().__init__(json.dumps(payload).encode())
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    def __init__(self, outcome):
        self.outcome = outcome
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def patch_opener(monkeypatch, outcome):
    opener = FakeOpener(outcome)
    handlers = []

    def build(*args):
        handlers.extend(args)
        return opener
    monkeypatch.setattr(telegram.urllib.request, 'build_opener', build)
    return opener, handlers


def http_error(code, payload):
    return urllib.error.HTTPError('https://api.telegram.org/bot%s/sendMessage' % TOKEN, code, 'x', {},
                                  io.BytesIO(json.dumps(payload).encode()))


def test_http_send_posts_json_with_timeout_no_redirects_no_proxy(monkeypatch):
    opener, handlers = patch_opener(monkeypatch, FakeResponse(200, {'ok': True, 'result': {}}))
    result = telegram.http_send(TOKEN, '-100123', 'merhaba <b>&')
    assert result == {'ok': True, 'status': 200, 'retry_after': None, 'description': ''}
    request, timeout = opener.requests[0]
    assert timeout == 10.0 and request.get_method() == 'POST'
    assert request.full_url == 'https://api.telegram.org/bot%s/sendMessage' % TOKEN
    body = json.loads(request.data)
    assert body['chat_id'] == '-100123' and body['text'] == 'merhaba <b>&' and 'parse_mode' not in body
    assert any(isinstance(h, telegram._NoRedirect) for h in handlers)
    proxy = [h for h in handlers if isinstance(h, telegram.urllib.request.ProxyHandler)]
    assert proxy and proxy[0].proxies == {}


def test_http_send_429_reports_retry_after_and_never_the_token(monkeypatch):
    patch_opener(monkeypatch, http_error(429, {'ok': False, 'description': 'Too Many Requests: retry after 7',
                                               'parameters': {'retry_after': 7}}))
    result = telegram.http_send(TOKEN, '1', 'x')
    assert result['status'] == 429 and result['retry_after'] == 7 and not result['ok']
    assert TOKEN not in json.dumps(result)


def test_http_send_network_error_is_class_name_only(monkeypatch):
    patch_opener(monkeypatch, urllib.error.URLError(TimeoutError('https://api.telegram.org/bot' + TOKEN)))
    result = telegram.http_send(TOKEN, '1', 'x')
    assert result == {'ok': False, 'status': None, 'retry_after': None, 'description': 'network: TimeoutError'}


def test_http_send_description_with_token_is_redacted(monkeypatch):
    patch_opener(monkeypatch, http_error(401, {'ok': False, 'description': 'Unauthorized ' + TOKEN}))
    result = telegram.http_send(TOKEN, '1', 'x')
    assert result['status'] == 401 and TOKEN not in result['description']


def test_redirect_handler_refuses_to_follow():
    handler = telegram._NoRedirect()
    assert handler.redirect_request(None, None, 302, 'Found', {}, 'https://evil.test/') is None


# ------------------------------------------------------------- classification

def test_classify_sent_retry_and_stop():
    assert telegram.classify({'ok': True, 'status': 200}, 1) == ('sent', 0, None)
    outcome, delay, error = telegram.classify({'ok': False, 'status': 429, 'retry_after': 17,
                                               'description': 'Too Many Requests'}, 1)
    assert (outcome, delay) == ('retry', 17) and error.startswith('429')
    assert telegram.classify({'ok': False, 'status': 429, 'retry_after': 99999}, 1)[1] == telegram.MAX_RETRY_AFTER
    assert telegram.classify({'ok': False, 'status': 502}, 1)[:2] == ('retry', 30)
    assert telegram.classify({'ok': False, 'status': None}, 3)[:2] == ('retry', 120)
    assert telegram.classify({'ok': False, 'status': None}, 20)[0] == 'failed'
    for status in (400, 401, 403, 404):
        assert telegram.classify({'ok': False, 'status': status, 'description': 'Bad Request'}, 1)[0] == 'failed'
    assert telegram.classify({'ok': False, 'status': 302}, 1) == ('failed', 0, '302: redirect_refused')
    assert telegram.classify({'ok': False, 'status': 500}, telegram.MAX_ATTEMPTS)[0] == 'failed'


# ------------------------------------------------------------- flood plan

def rows(*events):
    start = datetime(2026, 12, 16, tzinfo=timezone.utc)
    return [{'id': i, 'event': e, 'created_at': start + timedelta(seconds=i)} for i, e in enumerate(events)]


def test_plan_sends_everything_under_budget():
    send, collapse = telegram.plan(rows('waf', 'critical'), 20)
    assert [r['event'] for r in send] == ['critical', 'waf'] and collapse == []


def test_plan_collapses_overflow_keeping_critical_first():
    items = rows(*(['waf'] * 10 + ['resolved'] * 10 + ['critical'] * 5))
    send, collapse = telegram.plan(items, 20)
    assert len(send) == 19 and len(collapse) == 6
    assert [r['event'] for r in send[:5]] == ['critical'] * 5
    assert {r['event'] for r in collapse} == {'resolved'}
    assert telegram.plan(items, 0) == ([], [])


# ------------------------------------------------------------- messages

def test_alert_message_is_short_turkish_with_server_time_and_link(monkeypatch):
    monkeypatch.setenv('CONTROL_SERVER_NAME', 'cp1')
    row = {'rule': 'site_down', 'severity': 'critical', 'summary': 'acmehost.example yanıt vermiyor (502)',
           'domain': 'acmehost.example', 'opened_at': datetime(2026, 12, 16, 11, 3, tzinfo=timezone.utc)}
    text = telegram.render_alert(row, 'https://panel.example.test')
    assert text == ('🔴 Kritik: acmehost.example yanıt vermiyor (502)\nSunucu: cp1 · 16.12.2026 14:03\n'
                    'https://panel.example.test')
    resolved = telegram.render_alert(dict(row, resolved_at=row['opened_at']), '', resolved=True)
    assert resolved.startswith('✅ Çözüldü: acmehost.example')
    disk = telegram.render_alert({'rule': 'disk_used', 'severity': 'warning', 'summary': 'Disk %87'}, '')
    assert disk.startswith('🟠 Disk: Disk %87')
    other = telegram.render_alert({'rule': 'php_fpm', 'severity': 'critical', 'summary': 'FPM çöktü',
                                   'domain': 'ornek.com'}, '')
    assert other.startswith('🔴 Kritik: ornek.com: FPM çöktü')


def test_messages_strip_control_characters_and_are_bounded():
    row = {'rule': 'x_rule', 'severity': 'critical', 'summary': 'a\r\nb\x00' + 'z' * 5000}
    first = telegram.render_alert(row, '').split('\n')[0]
    assert '\r' not in first and '\x00' not in first and len(first) < 300
    summary = telegram.render_summary(['line %d\nmore' % i for i in range(40)])
    assert summary.startswith('⚠️ Bildirim yoğunluğu: 40 bildirim')
    assert '…ve 30 bildirim daha' in summary and len(summary) <= telegram.MAX_TEXT
    assert telegram.redact_body('x ' + TOKEN) == 'x ***'


def test_backup_and_waf_messages():
    assert telegram.render_backup_failed({'error_code': 'insufficient_space'}).startswith(
        '🔴 Yedek alınamadı: disk alanı yetersiz')
    now = datetime(2026, 12, 16, tzinfo=timezone.utc)
    assert '30 saat önce' in telegram.render_backup_stale(30.4, now, now)
    waf = telegram.render_waf({'domain': 'ornek.com', 'value': 0.42, 'detail': {'blocked': 120}})
    assert waf.startswith('🟠 WAF artışı: ornek.com · 120 istek engellendi (42%)')


def test_event_defaults():
    states = telegram.event_states({})
    assert states == {'critical': True, 'resolved': False, 'disk': True, 'backup': True, 'login': True,
                      'waf': True}
    assert telegram.event_states({'critical': False, 'bogus': True})['critical'] is False


# ------------------------------------------------------------- root helper

def run_helper(tmp_path, verb, payload=None):
    env = dict(os.environ, CLOUDPANEL_TELEGRAM_ENV_PATH=str(tmp_path / 'telegram.env'),
               CLOUDPANEL_TELEGRAM_ENV_OWNER='nobody-such-user')
    data = '' if payload is None else (payload if isinstance(payload, str) else json.dumps(payload))
    return subprocess.run([sys.executable, str(HELPER), verb], input=data, capture_output=True,
                          text=True, env=env, timeout=20)


def test_helper_sets_token_atomically_0600_and_never_echoes(tmp_path):
    env = tmp_path / 'telegram.env'
    env.write_text('# keep\nTELEGRAM_BOT_TOKEN=old\n')
    env.chmod(0o600)
    result = run_helper(tmp_path, 'set', {'token': TOKEN})
    assert result.returncode == 0 and json.loads(result.stdout) == {'token_set': True}
    assert TOKEN not in result.stdout + result.stderr
    text = env.read_text()
    assert '# keep' in text and text.count('TELEGRAM_BOT_TOKEN=') == 1
    assert (env.stat().st_mode & 0o777) == 0o600
    assert not [p for p in tmp_path.iterdir() if p.name.startswith('.telegram.env.')]
    assert telegram.load_token(env) == TOKEN


def test_helper_clear_and_rejections(tmp_path):
    env = tmp_path / 'telegram.env'
    env.write_text('TELEGRAM_BOT_TOKEN=' + TOKEN + '\n')
    env.chmod(0o600)
    for bad in ('not json', {'token': ''}, {'token': TOKEN + '\nX=1'}, {'token': 'abc'},
                {'token': TOKEN, 'extra': 1}, {'token': 'x' * 2000}, {'token': 5}):
        result = run_helper(tmp_path, 'set', bad)
        assert result.returncode != 0 and 'error' in json.loads(result.stdout)
        assert TOKEN in env.read_text()
    assert run_helper(tmp_path, 'nope').returncode == 2
    cleared = run_helper(tmp_path, 'clear')
    assert json.loads(cleared.stdout) == {'token_set': False}
    assert 'TELEGRAM_BOT_TOKEN' not in env.read_text()


# ------------------------------------------------------------- static wiring

def test_sudoers_deploy_and_units_wire_the_channel():
    sudoers = (SERVICE / 'sudoers').read_text()
    assert 'controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-telegram-secret ^set$' in sudoers
    assert 'controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-telegram-secret ^clear$' in sudoers
    assert 'cloudpanel-telegram-secret *' not in sudoers
    deploy = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
    assert 'install -o root -g root -m 755 ops/cloudpanel-telegram-secret /usr/local/sbin/cloudpanel-telegram-secret' in deploy
    assert "'ops/cloudpanel-telegram-secret|/usr/local/sbin/cloudpanel-telegram-secret'" in deploy
    for name in ('telegram.py', 'telegram_api.py'):
        assert "'services/control-api/%s|/opt/cloudpanel-control/api/%s'" % (name, name) in deploy
        assert ' services/control-api/%s ' % name in deploy
    assert 'ON telegram_settings, telegram_outbox TO controlapi' in deploy
    unit = (ROOT / 'ops' / 'systemd' / 'cloudpanel-mailer.service').read_text()
    assert 'ConditionPathExists=|/etc/cloudpanel-control/telegram.env' in unit
    assert 'Environment=CONTROL_TELEGRAM_ENV=/etc/cloudpanel-control/telegram.env' in unit
    assert 'IPAddressAllow' not in unit  # the worker must reach api.telegram.org
    worker = (ROOT / 'ops' / 'cloudpanel-mailer.py').read_text()
    assert 'telegram.run(connect' in worker


def test_token_travels_on_stdin_never_logged_or_stored():
    assert 'input=data' in API and "[SECRET_HELPER, verb]" in API.replace("'/usr/bin/sudo', '-n', ", '')
    assert 'repr=False' in API
    assert 'log.' not in API.split('def put_token')[1].split('def delete_token')[0]
    # Logs in the core module never carry the URL, token or response text.
    for line in CORE.splitlines():
        if 'log.' in line:
            assert 'token' not in line.lower() and 'url' not in line.lower() and 'description' not in line
    table = MIGRATION.split('CREATE TABLE IF NOT EXISTS telegram_settings')[1].split(');')[0]
    assert 'token' not in table.lower()


def test_ui_tab_is_csp_clean_and_token_is_write_only():
    assert "['telegram', N_('Telegram')]" in JS
    for text in ('Bot anahtarı', 'Sohbet kimliği', 'Test mesajı gönder', '/admin/notifications/telegram/test',
                 '/admin/notifications/telegram/token'):
        assert text in JS
    assert 'name="token" maxlength="128" autocomplete="new-password"' in JS
    assert 'value="' + "' + esc(tg.token" not in JS and 'token_hint' in JS
    for banned in (' style="', ' onclick=', ' onsubmit=', 'sessionStorage', 'eval(', '${'):
        assert banned not in JS, banned


def test_js_parses():
    node = shutil.which('node')
    if not node:
        pytest.skip('node not installed')
    result = subprocess.run([node, '--check', str(STATIC / 'views' / 'notifications.js')],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
