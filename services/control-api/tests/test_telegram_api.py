"""Telegram channel against PostgreSQL: admin API (token write-only, validation,
test-send rate limit, audit), state scan idempotency, per-event switches,
retry/429 handling and flood collapse. The HTTP call is always mocked."""
import json
import logging
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import telegram
from app import create_app
from database import connect
from identity import PASSWORDS

TOKEN = '123456789:' + 'AAHf3kD9x_Zq-7LmNoPqRsTuVwXyZ012345'
PW = 'CorrectHorseBatteryStaple'
ORIGIN = 'http://127.0.0.1:18880'


class FakeHelper:
    """Stands in for the root helper: writes the env file like it does."""

    def __init__(self, path):
        self.path = path
        self.calls = []

    def __call__(self, verb, payload=None):
        self.calls.append(verb)
        if verb == 'set':
            self.path.write_text('TELEGRAM_BOT_TOKEN=' + payload['token'] + '\n')
        else:
            self.path.write_text('\n')
        self.path.chmod(0o600)
        return {'token_set': verb == 'set'}


class FakeSender:
    """Mocked Telegram API: scripted responses, records every call."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, token, chat_id, text):
        self.calls.append({'token': token, 'chat_id': chat_id, 'text': text})
        if self.responses:
            return self.responses.pop(0)
        return {'ok': True, 'status': 200, 'retry_after': None, 'description': ''}


OK = {'ok': True, 'status': 200, 'retry_after': None, 'description': ''}


@pytest.fixture
def tg(pg_dsn, tmp_path, monkeypatch):
    monkeypatch.setenv('CONTROL_BROWSER_ORIGINS', ORIGIN)
    monkeypatch.setenv('CONTROL_SERVER_NAME', 'cp1')
    env = tmp_path / 'telegram.env'
    helper = FakeHelper(env)
    sender = FakeSender()
    app = create_app(dsn=pg_dsn, runner=lambda *a: {'ok': True}, provisioner=lambda sid: {'status': 'ready'},
                     mail_env_path=str(tmp_path / 'smtp.env'), telegram_env_path=str(env),
                     telegram_secret_helper=helper, telegram_sender=sender)
    encoded = PASSWORDS.hash(PW)
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO users(id,username,password_hash,role) VALUES('u-root','root',%s,'superadmin'),"
                   "('u-cust','ayse',%s,'customer')", (encoded, encoded))
        db.execute("UPDATE notification_settings SET panel_url='https://panel.example.test'")
    with TestClient(app, base_url=ORIGIN) as client:
        token = client.post('/auth/login', json={'username': 'root', 'password': PW}).json()['access_token']
        yield client, {'Authorization': 'Bearer ' + token}, pg_dsn, env, helper, sender


def configure(client, root, events=None):
    assert client.put('/admin/notifications/telegram/token', headers=root, json={'token': TOKEN}).status_code == 200
    # No backups exist in these tests; keep the daily "yedek eski" nag out
    # unless a test asks for backup events explicitly. The fixture's own login
    # would be announced too: login notices have their own tests.
    body = {'enabled': True, 'chat_id': '-1001234567890', 'events': dict({'backup': False, 'login': False}, **(events or {}))}
    r = client.put('/admin/notifications/telegram', headers=root, json=body)
    assert r.status_code == 200, r.text
    return r.json()


def opener(dsn):
    return lambda: connect(dsn)


def alert(dsn, rule='site_down', severity='critical', summary='acmehost.example yanıt vermiyor (502)',
          minutes_ago=1):
    with connect(dsn) as db:
        return db.execute(
            "INSERT INTO alerts(fingerprint,rule,severity,scope,summary,opened_at)"
            " VALUES(substr(md5(random()::text),1,16),%s,%s,'host',%s,now()-make_interval(mins => %s))"
            ' RETURNING id', (rule, severity, summary, minutes_ago)).fetchone()['id']


def outbox(dsn):
    with connect(dsn) as db:
        return db.execute('SELECT * FROM telegram_outbox ORDER BY created_at').fetchall()


def dump(dsn):
    with connect(dsn) as db:
        parts = []
        for table in ('telegram_settings', 'telegram_outbox', 'auth_events', 'mail_events'):
            parts.extend(json.dumps(r, default=str) for r in db.execute('SELECT * FROM ' + table).fetchall())
        return '\n'.join(parts)


def backdate_enable(dsn):
    with connect(dsn) as db:
        db.execute("UPDATE telegram_settings SET enabled_at=now()-interval '1 hour'")


# ------------------------------------------------------------------ admin API

def test_routes_are_superadmin_only(tg):
    client, root, dsn, env, helper, sender = tg
    cust = client.post('/auth/login', json={'username': 'ayse', 'password': PW}).json()['access_token']
    headers = {'Authorization': 'Bearer ' + cust}
    assert client.get('/admin/notifications/telegram').status_code == 401
    for method, path, body in (('get', '/admin/notifications/telegram', None),
                               ('put', '/admin/notifications/telegram', {}),
                               ('put', '/admin/notifications/telegram/token', {'token': TOKEN}),
                               ('delete', '/admin/notifications/telegram/token', None),
                               ('post', '/admin/notifications/telegram/test', None)):
        kwargs = {'headers': headers}
        if body is not None:
            kwargs['json'] = body
        assert getattr(client, method)(path, **kwargs).status_code == 403, path
    assert helper.calls == [] and sender.calls == []


def test_token_is_write_only_never_returned_stored_or_logged(tg, caplog):
    client, root, dsn, env, helper, sender = tg
    caplog.set_level(logging.DEBUG)
    state = client.get('/admin/notifications/telegram', headers=root).json()
    assert state['token_set'] is False and state['token_hint'] is None
    r = client.put('/admin/notifications/telegram/token', headers=root, json={'token': TOKEN})
    assert r.status_code == 200 and r.json() == {'token_set': True, 'token_hint': '…' + TOKEN[-4:]}
    assert helper.calls == ['set'] and TOKEN in env.read_text()
    state = client.get('/admin/notifications/telegram', headers=root)
    assert state.json()['token_set'] is True
    secret = TOKEN.split(':')[1]
    assert secret not in state.text and secret not in dump(dsn) and secret not in caplog.text
    bad = client.put('/admin/notifications/telegram/token', headers=root, json={'token': 'nope:' + secret})
    assert bad.status_code == 422 and secret not in bad.text
    newline = client.put('/admin/notifications/telegram/token', headers=root, json={'token': TOKEN + '\nX=1'})
    assert newline.status_code == 422
    assert helper.calls == ['set']
    cleared = client.delete('/admin/notifications/telegram/token', headers=root)
    assert cleared.json() == {'token_set': False, 'token_hint': None}
    with connect(dsn) as db:
        types = {r['type'] for r in db.execute('SELECT type FROM auth_events').fetchall()}
    assert {'telegram_token_set', 'telegram_token_clear'} <= types


def test_settings_validation_and_enable_requirements(tg):
    client, root, dsn, env, helper, sender = tg
    put = lambda body: client.put('/admin/notifications/telegram', headers=root, json=body)  # noqa: E731
    assert put({'enabled': False, 'chat_id': 'abc'}).status_code == 422
    assert put({'enabled': False, 'chat_id': '@ab'}).status_code == 422
    assert put({'enabled': False, 'chat_id': '42', 'events': {'bogus': True}}).status_code == 422
    assert put({'enabled': True, 'chat_id': ''}).status_code == 422
    assert put({'enabled': True, 'chat_id': '42'}).status_code == 409  # no token yet
    ok = put({'enabled': False, 'chat_id': '@katman_ops', 'events': {'resolved': True, 'waf': False}})
    assert ok.status_code == 200
    events = {e['key']: e['enabled'] for e in ok.json()['events']}
    assert events == {'critical': True, 'resolved': True, 'disk': True, 'backup': True, 'login': True, 'waf': False}
    state = configure(client, root)
    assert state['enabled'] is True and state['chat_id'] == '-1001234567890'


def test_test_send_reports_sanitized_error_and_is_rate_limited(tg):
    client, root, dsn, env, helper, sender = tg
    assert client.post('/admin/notifications/telegram/test', headers=root).status_code == 409
    configure(client, root)
    sender.responses = [OK, {'ok': False, 'status': 400, 'retry_after': None,
                             'description': 'Bad Request: chat not found bot' + TOKEN}]
    r = client.post('/admin/notifications/telegram/test', headers=root)
    assert r.status_code == 200 and r.json()['status'] == 'sent'
    assert sender.calls[0]['text'].startswith('✅ Test mesajı') and 'Sunucu: cp1' in sender.calls[0]['text']
    assert sender.calls[0]['chat_id'] == '-1001234567890'
    bad = client.post('/admin/notifications/telegram/test', headers=root)
    assert bad.status_code == 502 and 'chat not found' in bad.text
    assert TOKEN.split(':')[1] not in bad.text and TOKEN.split(':')[1] not in dump(dsn)
    codes = [client.post('/admin/notifications/telegram/test', headers=root).status_code for _ in range(5)]
    assert codes[-1] == 429 and len(sender.calls) <= 5
    with connect(dsn) as db:
        n = db.execute("SELECT count(*) AS n FROM auth_events WHERE type='telegram_test'").fetchone()['n']
    assert n >= 2


# ------------------------------------------------------------------ delivery

def test_alert_is_sent_once_across_repeated_and_overlapping_ticks(tg):
    client, root, dsn, env, helper, sender = tg
    configure(client, root)
    backdate_enable(dsn)
    alert(dsn)
    for _ in range(3):
        telegram.run(opener(dsn), env=str(env), sender=sender)
    texts = [c['text'] for c in sender.calls]
    assert len(texts) == 1 and texts[0].startswith('🔴 Kritik: acmehost.example yanıt vermiyor (502)')
    assert 'https://panel.example.test' in texts[0] and sender.calls[0]['token'] == TOKEN
    rows = outbox(dsn)
    assert len(rows) == 1 and rows[0]['status'] == 'sent' and rows[0]['attempts'] == 1


def test_escalation_is_sent_once_and_a_disk_alert_gets_a_second_message(tg):
    client, root, dsn, env, helper, sender = tg
    configure(client, root, events={'resolved': True})
    backdate_enable(dsn)
    disk = alert(dsn, rule='disk_used', severity='warning', summary='Disk %88')
    load = alert(dsn, rule='load1', severity='warning', summary='Yük 3', minutes_ago=300)
    alert(dsn, rule='swap_used', summary='Takas %90', minutes_ago=300)  # old, stays quiet
    telegram.run(opener(dsn), env=str(env), sender=sender)
    assert [c['text'].split('\n')[0] for c in sender.calls] == ['🟠 Disk: Disk %88']
    with connect(dsn) as db:
        db.execute("UPDATE alerts SET severity='critical',notify_due_at=now(),"
                   "opened_at=now()-interval '5 hours' WHERE id = ANY(%s)", ([disk, load],))
    for _ in range(3):
        telegram.run(opener(dsn), env=str(env), sender=sender)
    assert sorted(c['text'].split('\n')[0] for c in sender.calls[1:]) == [
        '🔴 Disk: Disk %88', '🔴 Kritik: Yük 3']
    with connect(dsn) as db:
        db.execute("UPDATE alerts SET status='resolved',resolved_at=now() WHERE id=%s", (disk,))
    telegram.run(opener(dsn), env=str(env), sender=sender)
    assert sender.calls[-1]['text'].startswith('✅ Çözüldü: Disk %88')


def test_disabled_channel_or_event_sends_nothing(tg):
    client, root, dsn, env, helper, sender = tg
    alert(dsn)
    assert telegram.run(opener(dsn), env=str(env), sender=sender) == {'enabled': False}
    configure(client, root, events={'critical': False})
    backdate_enable(dsn)
    alert(dsn, summary='ikinci')
    alert(dsn, rule='disk_used', severity='warning', summary='Disk %88')
    telegram.run(opener(dsn), env=str(env), sender=sender)
    assert [c['text'].split('\n')[0] for c in sender.calls] == ['🟠 Disk: Disk %88']


def test_event_switched_off_after_queueing_is_cancelled(tg):
    client, root, dsn, env, helper, sender = tg
    configure(client, root)
    backdate_enable(dsn)
    alert(dsn)
    telegram.run(opener(dsn), env=str(env), sender=sender, do_drain=False)
    client.put('/admin/notifications/telegram', headers=root,
               json={'enabled': True, 'chat_id': '-1001234567890', 'events': {'critical': False}})
    telegram.run(opener(dsn), env=str(env), sender=sender)
    assert sender.calls == [] and outbox(dsn)[0]['status'] == 'cancelled'


def test_events_before_enabling_are_not_sent(tg):
    client, root, dsn, env, helper, sender = tg
    alert(dsn, minutes_ago=5)
    configure(client, root)
    telegram.run(opener(dsn), env=str(env), sender=sender)
    assert sender.calls == []


def test_resolved_notice_only_for_alerts_sent_to_telegram(tg):
    client, root, dsn, env, helper, sender = tg
    configure(client, root, events={'resolved': True})
    backdate_enable(dsn)
    first = alert(dsn)
    telegram.run(opener(dsn), env=str(env), sender=sender)
    with connect(dsn) as db:
        db.execute("UPDATE alerts SET status='resolved',resolved_at=now() WHERE id=%s", (first,))
    telegram.run(opener(dsn), env=str(env), sender=sender)
    telegram.run(opener(dsn), env=str(env), sender=sender)
    heads = [c['text'].split('\n')[0] for c in sender.calls]
    assert heads == ['🔴 Kritik: acmehost.example yanıt vermiyor (502)',
                     '✅ Çözüldü: acmehost.example yanıt vermiyor (502)']


def test_transient_failure_retries_with_backoff_and_4xx_stops(tg):
    client, root, dsn, env, helper, sender = tg
    configure(client, root)
    backdate_enable(dsn)
    alert(dsn)
    sender.responses = [{'ok': False, 'status': 502, 'retry_after': None, 'description': 'Bad Gateway'}]
    telegram.run(opener(dsn), env=str(env), sender=sender)
    row = outbox(dsn)[0]
    assert row['status'] == 'pending' and row['attempts'] == 1 and row['last_error'].startswith('502')
    telegram.run(opener(dsn), env=str(env), sender=sender)
    assert len(sender.calls) == 1  # backoff: not due yet
    with connect(dsn) as db:
        db.execute('UPDATE telegram_outbox SET next_attempt_at=now()')
    telegram.run(opener(dsn), env=str(env), sender=sender)
    assert len(sender.calls) == 2 and outbox(dsn)[0]['status'] == 'sent'

    alert(dsn, summary='başka')
    sender.responses = [{'ok': False, 'status': 400, 'retry_after': None, 'description': 'Bad Request: chat not found'}]
    telegram.run(opener(dsn), env=str(env), sender=sender)
    failed = [r for r in outbox(dsn) if r['status'] == 'failed']
    assert len(failed) == 1 and 'chat not found' in failed[0]['last_error']
    telegram.run(opener(dsn), env=str(env), sender=sender)
    assert len(sender.calls) == 3


def test_429_respects_retry_after_and_defers_the_rest_of_the_batch(tg):
    client, root, dsn, env, helper, sender = tg
    configure(client, root)
    backdate_enable(dsn)
    for i in range(3):
        alert(dsn, summary='olay %d' % i)
    sender.responses = [OK, {'ok': False, 'status': 429, 'retry_after': 42, 'description': 'Too Many Requests'}]
    result = telegram.run(opener(dsn), env=str(env), sender=sender)
    assert result['delivered']['sent'] == 1 and result['delivered']['retry'] == 1
    assert result['delivered']['deferred'] == 1 and len(sender.calls) == 2
    with connect(dsn) as db:
        waits = db.execute("SELECT extract(epoch FROM next_attempt_at-now()) AS s FROM telegram_outbox"
                           " WHERE status='pending'").fetchall()
    assert len(waits) == 2 and all(35 <= w['s'] <= 43 for w in waits)


def test_flood_is_collapsed_into_one_summary(tg):
    client, root, dsn, env, helper, sender = tg
    configure(client, root)
    backdate_enable(dsn)
    for i in range(30):
        alert(dsn, summary='site%d.com yanıt vermiyor' % i)
    result = telegram.run(opener(dsn), env=str(env), sender=sender)
    assert len(sender.calls) == telegram.RATE_PER_MINUTE
    assert result['delivered']['collapsed'] == 30 - (telegram.RATE_PER_MINUTE - 1)
    assert sender.calls[-1]['text'].startswith('⚠️ Bildirim yoğunluğu: 11 bildirim')
    statuses = [r['status'] for r in outbox(dsn)]
    assert statuses.count('collapsed') == 11 and statuses.count('sent') == 20
    # The per-minute budget is spent: new events wait for the next minute.
    alert(dsn, summary='geç gelen')
    telegram.run(opener(dsn), env=str(env), sender=sender)
    assert len(sender.calls) == telegram.RATE_PER_MINUTE


def test_backup_failed_and_stale_once_per_day(tg):
    client, root, dsn, env, helper, sender = tg
    configure(client, root, events={'critical': False, 'backup': True})
    backdate_enable(dsn)
    now = datetime.now(timezone.utc)
    with connect(dsn) as db:
        db.execute("INSERT INTO backup_runs(id,status,trigger,started_at,finished_at,error_code)"
                   " VALUES(gen_random_uuid(),'succeeded','schedule',%s,%s,NULL),"
                   "(gen_random_uuid(),'failed','schedule',now()-interval '5 minutes',now()-interval '1 minute',"
                   "'insufficient_space')", (now - timedelta(hours=40), now - timedelta(hours=40)))
    for _ in range(2):
        telegram.run(opener(dsn), env=str(env), sender=sender)
    heads = sorted(c['text'].split('\n')[0] for c in sender.calls)
    assert heads == ['🔴 Yedek alınamadı: disk alanı yetersiz',
                     '🟠 Yedek eski: son başarılı yedek 40 saat önce']


def test_missing_token_file_reports_code_only(tg):
    client, root, dsn, env, helper, sender = tg
    configure(client, root)
    env.chmod(0o644)
    assert telegram.run(opener(dsn), env=str(env), sender=sender) == {'enabled': True,
                                                                      'error': 'token_permissions'}
