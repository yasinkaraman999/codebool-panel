"""Mailer core: SMTP modes, retries, suppression, rate limits, secrecy."""
import email
import email.policy
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.header import decode_header, make_header
from pathlib import Path

import pytest

import mailer
from database import connect
from mail_fake_smtp import FakeSMTPServer

SECRET = 'hunter2-secret-value'
SERVICE_DIR = Path(__file__).resolve().parents[1]


@pytest.fixture
def env_file(tmp_path):
    path = tmp_path / 'smtp.env'
    path.write_text('SMTP_PASSWORD=%s\nSMTP_USER=mailer\n' % SECRET, encoding='utf-8')
    path.chmod(0o600)
    return path


def enable(dsn, port, mode='plain', username='', enabled=True):
    with connect(dsn) as db:
        db.execute(
            "UPDATE mail_settings SET host='127.0.0.1',port=%s,mode=%s,username=%s,"
            " from_addr='bildirim@example.test',from_name='CloudPanel',"
            ' enabled=%s,tls_verify=true WHERE id', (port, mode, username, enabled))


def engine(dsn, env_file, **kwargs):
    kwargs.setdefault('sleep', lambda seconds: None)
    return mailer.Mailer(lambda: connect(dsn), env_path=env_file, **kwargs)


def enqueue(dsn, key='k1', subject='Türkçe konuğu', body='Merhaba ığüşöç'):
    with connect(dsn) as db:
        return mailer.Mailer(lambda: connect(dsn)).enqueue(
            db, to='alic@example.test', subject=subject, text=body,
            html='<p>%s</p>' % body, template='test_mail', idempotency_key=key)


def deliver(dsn, env_file, **kwargs):
    mail = engine(dsn, env_file, **kwargs)
    with connect(dsn) as db:
        rows = mail.claim(db)
    return [mail.process(row) for row in rows]


def dump_text(dsn):
    with connect(dsn) as db:
        return db.execute(
            "SELECT coalesce(string_agg(chunk,' '),'') AS text FROM ("
            " SELECT host||' '||username||' '||from_addr||' '||from_name||' '||"
            " reply_to||' '||coalesce(last_error,'') AS chunk FROM mail_settings"
            ' UNION ALL'
            " SELECT \"to\"||' '||subject||' '||body_text||' '||coalesce(body_html,'')||"
            " ' '||coalesce(last_error,'')||' '||idempotency_key||' '||payload_json::text"
            ' FROM mail_outbox'
            ' UNION ALL SELECT event||%s||detail::text FROM mail_events'
            ") aggregate", (' ',)).fetchone()['text']


# ---------------------------------------------------------------- validation

@pytest.mark.parametrize('value', [
    'a@example.test', 'first.last+tag@sub.example.test'])
def test_address_validation_accepts_real_mailboxes(value):
    assert mailer.validate_address(value) == value


@pytest.mark.parametrize('value', [
    '', 'no-at-sign', 'a@b', 'a@b.c\r\nBcc: x@y.z', 'Ad Soyad <a@b.co>',
    'a@b.co, c@d.co', 'a b@example.test', 'a@-bad.test'])
def test_address_validation_rejects_injection_and_display_names(value):
    with pytest.raises(ValueError):
        mailer.validate_address(value)


def test_subject_rejects_crlf_and_overlong_values():
    assert mailer.validate_subject('  Konu  ') == 'Konu'
    for value in ('', 'a\r\nBcc: x@y.z', 'a\nX: y', 'x' * 201):
        with pytest.raises(ValueError):
            mailer.validate_subject(value)


def test_idempotency_key_pattern():
    assert mailer.validate_key('alert-critical:abc') == 'alert-critical:abc'
    for value in ('', 'a b', 'a\nb', 'x' * 201):
        with pytest.raises(ValueError):
            mailer.validate_key(value)


# ------------------------------------------------------------------ secrets

def test_load_smtp_env_requires_0600(tmp_path):
    path = tmp_path / 'smtp.env'
    path.write_text('SMTP_PASSWORD=%s\n' % SECRET)
    path.chmod(0o644)
    with pytest.raises(mailer.AuthConfigError) as raised:
        mailer.load_smtp_env(path)
    assert raised.value.code == 'smtp_env_permissions'


def test_load_smtp_env_parses_allowed_keys_and_ignores_others(tmp_path):
    path = tmp_path / 'smtp.env'
    path.write_text('SMTP_PASSWORD="%s"\nSMTP_USER=mailer\nEVIL=1\n# comment\n' % SECRET)
    path.chmod(0o600)
    values = mailer.load_smtp_env(path)
    assert values == {'SMTP_PASSWORD': SECRET, 'SMTP_USER': 'mailer'}


def test_missing_env_is_reported_without_leaking(tmp_path):
    status = mailer.env_status(tmp_path / 'absent.env')
    assert status == {'ok': False, 'code': 'smtp_env_missing', 'configured': False}


def test_settings_reject_secret_material():
    clean = {'host': 'smtp.example.test', 'from_addr': 'a@example.test',
             'from_name': 'CloudPanel', 'username': '', 'reply_to': ''}
    mailer.assert_no_secret_material(clean, SECRET)
    with pytest.raises(ValueError):
        mailer.assert_no_secret_material({**clean, 'username': 'password=%s' % SECRET}, SECRET)
    with pytest.raises(ValueError):
        mailer.assert_no_secret_material({**clean, 'from_name': SECRET}, SECRET)
    with pytest.raises(ValueError):
        mailer.assert_no_secret_material({**clean, 'smtp_password': SECRET})


def test_redaction_removes_secret_addresses_and_tokens():
    failure = mailer.redact_error(
        Exception('AUTH password=%s to a@example.test' % SECRET), SECRET)
    assert SECRET not in failure
    assert 'a@example.test' not in failure
    assert failure.startswith('unknown:')


def test_error_codes_cover_expected_failures():
    import smtplib
    import socket
    import ssl
    assert mailer.error_code(smtplib.SMTPAuthenticationError(535, b'no')) == 'auth_failed'
    assert mailer.error_code(smtplib.SMTPNotSupportedError('x')) == 'tls_failed'
    assert mailer.error_code(ssl.SSLError('x')) == 'tls_failed'
    assert mailer.error_code(socket.timeout()) == 'timeout'
    assert mailer.error_code(ConnectionRefusedError()) == 'connect_failed'
    assert mailer.error_code(mailer.AuthConfigError('auth_missing')) == 'auth_missing'


def test_message_is_utf8_without_header_injection(env_file):
    settings = {'from_addr': 'bildirim@example.test', 'from_name': 'Katman Paneli',
                'reply_to': 'yanit@example.test'}
    message = mailer.format_message(settings, 'a@example.test', [], 'Türkçe özet — ığüşöç',
                                    'Merhaba dünya', '<b>Merhaba</b>')
    subject = str(make_header(decode_header(message['Subject'])))
    assert subject == 'Türkçe özet — ığüşöç'
    assert '<bildirim@example.test>' in message['From']
    assert message['Reply-To'] == 'yanit@example.test'
    assert 'Bcc' not in message


def test_long_turkish_subject_is_accepted_and_survives_the_wire(env_file):
    """A subject over 76 characters used to be refused, so the alert was lost."""
    settings = {'from_addr': 'bildirim@example.test', 'from_name': 'Katman Yönetim Paneli ' * 4}
    subject = 'Kritik uyarı: ' + 'şifreli yedek doğrulanamadı, güncel değil ' * 4
    message = mailer.format_message(settings, 'a@example.test', [], subject, 'x', '<b>x</b>')
    parsed = email.message_from_bytes(message.as_bytes(), policy=email.policy.default)
    assert parsed['Subject'].split() == subject.split()
    assert parsed['To'] == 'a@example.test'


# --------------------------------------------------------------------- queue

def test_enqueue_is_idempotent(pg_dsn, env_file):
    enable(pg_dsn, 2525)
    first = enqueue(pg_dsn, 'same-key')
    second = enqueue(pg_dsn, 'same-key')
    assert first['status'] == 'pending' and first['id']
    assert second == {'id': first['id'], 'status': 'duplicate'}
    with connect(pg_dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM mail_outbox').fetchone()['n'] == 1


def test_enqueue_when_disabled_writes_no_row(pg_dsn, env_file):
    with connect(pg_dsn) as db:
        db.execute('UPDATE mail_settings SET enabled=false')
        outcome = mailer.Mailer(lambda: connect(pg_dsn)).enqueue(
            db, to='a@example.test', subject='x', text='y', idempotency_key='off')
        assert outcome == {'id': None, 'status': 'disabled'}
        assert db.execute('SELECT count(*) AS n FROM mail_outbox').fetchone()['n'] == 0
        assert db.execute("SELECT count(*) AS n FROM mail_events WHERE event='disabled'"
                          ).fetchone()['n'] == 1


def test_enqueue_suppressed_address_is_audited(pg_dsn, env_file):
    enable(pg_dsn, 2525)
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO mail_suppression(email,reason) VALUES('a@example.test','bounce')")
        outcome = mailer.Mailer(lambda: connect(pg_dsn)).enqueue(
            db, to='a@example.test', subject='x', text='y', idempotency_key='sup')
        assert outcome['status'] == 'suppressed'
        row = db.execute('SELECT status FROM mail_outbox WHERE id=%s', (outcome['id'],)).fetchone()
        assert row['status'] == 'suppressed'


def test_enqueue_rejects_header_injection(pg_dsn, env_file):
    enable(pg_dsn, 2525)
    with connect(pg_dsn) as db:
        with pytest.raises(ValueError):
            mailer.Mailer(lambda: connect(pg_dsn)).enqueue(
                db, to='a@example.test', subject='x\r\nBcc: evil@example.test',
                text='y', idempotency_key='inject')
        with pytest.raises(ValueError):
            mailer.Mailer(lambda: connect(pg_dsn)).enqueue(
                db, to='a@example.test\r\nBcc: evil@example.test', subject='x',
                text='y', idempotency_key='inject2')


def test_claim_only_due_pending_rows(pg_dsn, env_file):
    enable(pg_dsn, 2525)
    enqueue(pg_dsn, 'due')
    enqueue(pg_dsn, 'future')
    with connect(pg_dsn) as db:
        db.execute("UPDATE mail_outbox SET next_attempt_at=now() + interval '1 hour'"
                   " WHERE idempotency_key='future'")
    with connect(pg_dsn) as db:
        rows = engine(pg_dsn, env_file).claim(db)
    assert [row['idempotency_key'] for row in rows] == ['due']
    assert rows[0]['status'] == 'sending' and rows[0]['attempts'] == 1


def test_claim_is_disabled_with_settings(pg_dsn, env_file):
    enable(pg_dsn, 2525, enabled=False)
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO mail_outbox(\"to\",subject,body_text,idempotency_key)"
                   " VALUES('a@example.test','x','y','k')")
    with connect(pg_dsn) as db:
        assert engine(pg_dsn, env_file).claim(db) == []


def test_claim_concurrency_never_returns_the_same_row(pg_dsn, env_file):
    enable(pg_dsn, 2525)
    for index in range(5):
        enqueue(pg_dsn, 'c%d' % index)
    mail = engine(pg_dsn, env_file)

    def take():
        with connect(pg_dsn) as db:
            return [row['id'] for row in mail.claim(db, limit=2)]

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = list(pool.map(lambda _: take(), range(2)))
    assert len(first) == len(second) == 2
    assert not set(first) & set(second)
    with connect(pg_dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM mail_outbox WHERE status='sending'"
                          ).fetchone()['n'] == 4


def test_reclaim_returns_stuck_sending_rows(pg_dsn, env_file):
    enable(pg_dsn, 2525)
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO mail_outbox(\"to\",subject,body_text,idempotency_key,"
                   " status,claimed_at) VALUES('a@example.test','x','y','stuck','sending',"
                   " now() - interval '20 minutes')")
    with connect(pg_dsn) as db:
        assert engine(pg_dsn, env_file).reclaim(db) == 1
    with connect(pg_dsn) as db:
        assert db.execute("SELECT status FROM mail_outbox WHERE idempotency_key='stuck'"
                          ).fetchone()['status'] == 'pending'


# ------------------------------------------------------------------ delivery

def test_successful_delivery_records_sent(pg_dsn, env_file, caplog):
    with FakeSMTPServer() as smtp:
        enable(pg_dsn, smtp.port)
        item = enqueue(pg_dsn, 'ok')
        with caplog.at_level(logging.INFO, logger='cloudpanel.mail'):
            assert deliver(pg_dsn, env_file) == ['sent']
        assert len(smtp.messages) == 1
        with connect(pg_dsn) as db:
            row = db.execute('SELECT * FROM mail_outbox WHERE id=%s', (item['id'],)).fetchone()
            assert row['status'] == 'sent' and row['sent_at'] is not None
            events = [r['event'] for r in db.execute(
                'SELECT event FROM mail_events WHERE outbox_id=%s', (item['id'],))]
        assert 'enqueued' in events and 'sent' in events
        raw = smtp.messages[0]
        assert b'Bcc' not in raw
        parsed = email.message_from_bytes(raw, policy=email.policy.default)
        assert str(make_header(decode_header(parsed['Subject']))) == 'Türkçe konuğu'
        body = parsed.get_body(preferencelist=('plain',)).get_content()
        assert 'ığüşöç' in body
    assert SECRET not in caplog.text


def test_auth_failure_is_permanent_and_redacted(pg_dsn, env_file):
    with FakeSMTPServer(fail_auth=True) as smtp:
        enable(pg_dsn, smtp.port, username='mailer')
        enqueue(pg_dsn, 'auth')
        assert deliver(pg_dsn, env_file) == ['failed']
        assert ('mailer', SECRET) in smtp.credentials
    with connect(pg_dsn) as db:
        row = db.execute('SELECT last_error FROM mail_outbox').fetchone()
    assert row['last_error'].startswith('auth_failed')
    assert SECRET not in row['last_error']


def test_starttls_against_a_server_without_tls_fails_as_tls(pg_dsn, env_file):
    with FakeSMTPServer(support_starttls=False) as smtp:
        enable(pg_dsn, smtp.port, mode='starttls')
        enqueue(pg_dsn, 'tls')
        assert deliver(pg_dsn, env_file) == ['failed']
    with connect(pg_dsn) as db:
        error = db.execute('SELECT last_error FROM mail_outbox').fetchone()['last_error']
    assert error.startswith('tls_failed')


def test_timeout_is_retryable_and_bounded(pg_dsn, env_file):
    with FakeSMTPServer(delay=0.6) as smtp:
        enable(pg_dsn, smtp.port)
        enqueue(pg_dsn, 'timeout')
        outcomes = deliver(pg_dsn, env_file, timeout=0.15)
    assert outcomes == ['retry']
    with connect(pg_dsn) as db:
        row = db.execute('SELECT last_error,status,next_attempt_at FROM mail_outbox').fetchone()
    assert row['status'] == 'pending'
    assert row['last_error'].startswith('timeout')
    assert row['next_attempt_at'] is not None


def test_transient_smtp_failures_retry_with_exponential_backoff(pg_dsn, env_file):
    sleeps = []
    with FakeSMTPServer(fail_data=2) as smtp:
        enable(pg_dsn, smtp.port)
        enqueue(pg_dsn, 'retry')
        outcomes = deliver(pg_dsn, env_file, sleep=sleeps.append)
        assert outcomes == ['sent']
        assert len(smtp.messages) == 1
    assert sleeps == [1, 2]


def test_attempt_ceiling_marks_row_failed(pg_dsn, env_file):
    with FakeSMTPServer(fail_data=10) as smtp:
        enable(pg_dsn, smtp.port)
        item = enqueue(pg_dsn, 'ceiling')
        with connect(pg_dsn) as db:
            db.execute('UPDATE mail_outbox SET attempts=2 WHERE id=%s', (item['id'],))
        assert deliver(pg_dsn, env_file) == ['failed']
    with connect(pg_dsn) as db:
        row = db.execute('SELECT status,attempts,last_error FROM mail_outbox').fetchone()
    assert row['status'] == 'failed' and row['attempts'] == 3
    assert row['last_error'].startswith(('data_rejected', 'smtp_rejected'))


def test_rate_limit_throttles_second_message(pg_dsn, env_file):
    with FakeSMTPServer() as smtp:
        enable(pg_dsn, smtp.port)
        enqueue(pg_dsn, 'rate-one')
        enqueue(pg_dsn, 'rate-two')
        outcomes = deliver(pg_dsn, env_file, limits=(1, 100))
        assert outcomes == ['sent', 'throttled']
        assert len(smtp.messages) == 1
    with connect(pg_dsn) as db:
        row = db.execute("SELECT status FROM mail_outbox WHERE idempotency_key='rate-two'").fetchone()
        assert row['status'] == 'pending'


def test_suppressed_recipient_is_never_sent(pg_dsn, env_file):
    with FakeSMTPServer() as smtp:
        enable(pg_dsn, smtp.port)
        item = enqueue(pg_dsn, 'suppressed')
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO mail_suppression(email) VALUES('alic@example.test')")
        assert deliver(pg_dsn, env_file) == ['suppressed']
        assert smtp.messages == []
    with connect(pg_dsn) as db:
        assert db.execute('SELECT status FROM mail_outbox WHERE id=%s',
                          (item['id'],)).fetchone()['status'] == 'suppressed'


def test_health_reports_queue_and_secret_state(pg_dsn, env_file):
    with FakeSMTPServer() as smtp:
        enable(pg_dsn, smtp.port)
        enqueue(pg_dsn, 'health')
        deliver(pg_dsn, env_file)
    with connect(pg_dsn) as db:
        data = mailer.health(db, env_file)
    assert data['enabled'] is True
    assert data['queue']['sent'] == 1
    assert data['last_sent_at']
    assert data['secret_configured'] is True
    assert data['rate']['minute'] == 1


def test_no_secret_reaches_the_database_after_a_failure(pg_dsn, env_file):
    with FakeSMTPServer(fail_auth=True) as smtp:
        enable(pg_dsn, smtp.port, username='mailer')
        enqueue(pg_dsn, 'leak')
        deliver(pg_dsn, env_file)
    text = dump_text(pg_dsn)
    assert SECRET not in text


def test_mailer_source_never_shells_out():
    source = (SERVICE_DIR / 'mailer.py').read_text()
    assert 'subprocess' not in source
    assert re.search(r'smtplib', source)


def test_contract_constants():
    assert mailer.SMTP_TIMEOUT == 10
    assert mailer.MAX_ATTEMPTS == 3
    assert mailer.MODES == ('starttls', 'ssl', 'plain')
    assert mailer.BATCH_LIMIT == 25
    assert mailer.MAX_RECIPIENTS == 10


def test_authentication_succeeds_with_relay_credentials(pg_dsn, env_file):
    with FakeSMTPServer() as smtp:
        enable(pg_dsn, smtp.port, username='mailer')
        enqueue(pg_dsn, 'auth-ok')
        assert deliver(pg_dsn, env_file) == ['sent']
        assert ('mailer', SECRET) in smtp.credentials
        assert len(smtp.messages) == 1
