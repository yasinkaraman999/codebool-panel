"""State-driven enqueue and the oneshot worker entry point."""
import importlib.util
import json
from pathlib import Path

import pytest

import mailer
from database import connect
from mail_fake_smtp import FakeSMTPServer

ROOT = Path(__file__).resolve().parents[3]
SERVICE_DIR = Path(__file__).resolve().parents[1]


def worker_module():
    spec = importlib.util.spec_from_file_location(
        'cloudpanel_mailer_worker', ROOT / 'ops' / 'cloudpanel-mailer.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def env_file(tmp_path):
    path = tmp_path / 'smtp.env'
    path.write_text('SMTP_PASSWORD=worker-secret\n')
    path.chmod(0o600)
    return path


def enable(dsn, port=2525, enabled=True):
    with connect(dsn) as db:
        db.execute(
            "UPDATE mail_settings SET host='127.0.0.1',port=%s,mode='plain',"
            " from_addr='bildirim@example.test',from_name='CloudPanel',"
            ' enabled=%s,tls_verify=true WHERE id', (port, enabled))


def seed_alert(dsn, fingerprint='a' * 16, rule='disk_used', severity='critical',
               summary='Disk %92 dolu', detail='{}'):
    with connect(dsn) as db:
        db.execute(
            "INSERT INTO alerts(fingerprint,rule,severity,status,scope,summary,detail,"
            ' opened_at,last_seen) VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb,now(),now())',
            (fingerprint, rule, severity, 'open', 'host', summary, detail))


def seed_fresh_backup(dsn):
    with connect(dsn) as db:
        db.execute(
            "INSERT INTO backup_runs(id,status,trigger,finished_at)"
            " VALUES('22222222-2222-2222-2222-222222222222','succeeded','schedule',now())")


def notify(dsn, env_file, **kwargs):
    connector = lambda: connect(dsn)  # noqa: E731
    engine = mailer.Mailer(connector, env_path=env_file)
    return mailer.notify_from_state(connector, engine, **kwargs)


def rows(dsn, template=None):
    with connect(dsn) as db:
        if template:
            return db.execute('SELECT * FROM mail_outbox WHERE template=%s ORDER BY created_at',
                              (template,)).fetchall()
        return db.execute('SELECT * FROM mail_outbox ORDER BY created_at').fetchall()


def test_critical_alert_is_enqueued_once(pg_dsn, env_file):
    enable(pg_dsn)
    seed_alert(pg_dsn, fingerprint='1' * 16)
    first = notify(pg_dsn, env_file)
    assert first['critical'] == 1
    second = notify(pg_dsn, env_file)
    assert second['critical'] == 0
    stored = rows(pg_dsn, 'alert_critical')
    assert len(stored) == 1
    assert stored[0]['idempotency_key'].startswith('alert-critical:')


def test_escalated_alert_is_mailed_once_and_old_open_ones_stay_quiet(pg_dsn, env_file):
    enable(pg_dsn)
    seed_alert(pg_dsn, fingerprint='1' * 16)   # critical, open since yesterday
    seed_alert(pg_dsn, fingerprint='2' * 16)
    with connect(pg_dsn) as db:
        db.execute("UPDATE alerts SET opened_at=now()-interval '1 day'")
    assert notify(pg_dsn, env_file)['critical'] == 0
    with connect(pg_dsn) as db:
        db.execute('UPDATE alerts SET notify_due_at=now() WHERE fingerprint=%s', ('2' * 16,))
    assert notify(pg_dsn, env_file)['critical'] == 1
    assert notify(pg_dsn, env_file)['critical'] == 0
    assert len(rows(pg_dsn, 'alert_critical')) == 1


def test_warning_digest_is_hourly(pg_dsn, env_file):
    enable(pg_dsn)
    with connect(pg_dsn) as db:  # the hourly digest is an opt-in operator type
        db.execute("UPDATE notification_types SET enabled=true WHERE key='op_warning_digest'")
    seed_alert(pg_dsn, fingerprint='2' * 16, rule='load1', severity='warning',
               summary='Yük yüksek')
    first = notify(pg_dsn, env_file)
    second = notify(pg_dsn, env_file)
    assert first['digest'] == 1
    assert second['digest'] == 0
    assert len(rows(pg_dsn, 'alert_warning_digest')) == 1


def test_backup_failure_and_staleness_are_enqueued(pg_dsn, env_file):
    enable(pg_dsn)
    with connect(pg_dsn) as db:
        db.execute(
            "INSERT INTO backup_runs(id,status,trigger,finished_at,error_code)"
            " VALUES('11111111-1111-1111-1111-111111111111','failed','schedule',now(),'dump_failed')")
    outcome = notify(pg_dsn, env_file)
    assert outcome['backup'] == 2
    assert len(rows(pg_dsn, 'backup_failed')) == 1
    assert len(rows(pg_dsn, 'backup_stale')) == 1
    again = notify(pg_dsn, env_file)
    assert again['backup'] == 0


def test_waf_spike_is_enqueued_with_dedupe(pg_dsn, env_file):
    enable(pg_dsn)
    seed_alert(pg_dsn, fingerprint='3' * 16, rule='waf_fp_spike', severity='warning',
               summary='WAF yanlış pozitif artışı',
               detail=json.dumps({'requests': 100, 'blocked': 60}))
    first = notify(pg_dsn, env_file)
    second = notify(pg_dsn, env_file)
    assert first['waf'] == 1 and second['waf'] == 0
    stored = rows(pg_dsn, 'waf_fp_spike')
    assert len(stored) == 1 and '60' in stored[0]['body_text']


def test_preferences_disable_notifications(pg_dsn, env_file):
    enable(pg_dsn)
    seed_alert(pg_dsn, fingerprint='4' * 16)
    with connect(pg_dsn) as db:
        db.execute("UPDATE mail_preferences SET critical=false, warning_digest=false,"
                   ' backup=false, waf=false')
    outcome = notify(pg_dsn, env_file)
    assert outcome['critical'] == 0 and outcome['backup'] == 0
    assert rows(pg_dsn) == []


def test_disabled_settings_make_no_state_queries_mutate_mail(pg_dsn, env_file):
    enable(pg_dsn, enabled=False)
    seed_alert(pg_dsn, fingerprint='5' * 16)
    outcome = notify(pg_dsn, env_file)
    assert outcome['enabled'] is False
    assert rows(pg_dsn) == []


def test_worker_run_enqueues_and_delivers(pg_dsn, env_file, monkeypatch):
    worker = worker_module()
    monkeypatch.setenv('CONTROL_SMTP_ENV', str(env_file))
    with FakeSMTPServer() as smtp:
        enable(pg_dsn, smtp.port)
        seed_fresh_backup(pg_dsn)
        seed_alert(pg_dsn, fingerprint='6' * 16)
        with connect(pg_dsn) as db:  # sent from 08:00 to 14:00: not part of this test
            db.execute("INSERT INTO notification_types(key,audience,enabled) VALUES('op_daily_digest','operator',false)"
                       ' ON CONFLICT(key) DO UPDATE SET enabled=false')
        summary = worker.run(mailer, lambda: connect(pg_dsn), limit=10)
        assert summary['enqueued']['critical'] == 1
        assert summary['drained'] == {'sent': 1}
        assert len(smtp.messages) == 1
    with connect(pg_dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM mail_outbox WHERE status='sent'"
                          ).fetchone()['n'] == 1


def test_worker_health_cli(pg_dsn, env_file, monkeypatch, capsys):
    worker = worker_module()
    monkeypatch.setenv('CONTROL_DATABASE_URL', pg_dsn)
    monkeypatch.setenv('CONTROL_API_DIR', str(SERVICE_DIR))
    monkeypatch.setenv('CONTROL_SMTP_ENV', str(env_file))
    assert worker.main(['--health']) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload['enabled'] is False
    assert payload['secret_configured'] is True


def test_worker_drain_only_mode(pg_dsn, env_file, monkeypatch):
    worker = worker_module()
    monkeypatch.setenv('CONTROL_SMTP_ENV', str(env_file))
    with FakeSMTPServer() as smtp:
        enable(pg_dsn, smtp.port)
        seed_alert(pg_dsn, fingerprint='7' * 16)
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO mail_outbox(\"to\",subject,body_text,idempotency_key)"
                       " VALUES('alic@example.test','Elle','gövde','manual-1')")
        summary = worker.run(mailer, lambda: connect(pg_dsn), limit=10, do_enqueue=False)
        assert summary['enqueued'] is None
        assert summary['drained'] == {'sent': 1}
        assert rows(pg_dsn, 'alert_critical') == []



def test_alerts_go_to_notify_recipients_not_the_sender(pg_dsn, env_file):
    enable(pg_dsn)
    with connect(pg_dsn) as db:
        db.execute("UPDATE mail_preferences SET notify_to='ops@example.test, ikinci@example.test'")
    seed_alert(pg_dsn, fingerprint='3' * 16)
    assert notify(pg_dsn, env_file)['critical'] == 1
    stored = rows(pg_dsn, 'alert_critical')[0]
    assert stored['to'] == 'ops@example.test'
    assert list(stored['cc'] or []) == ['ikinci@example.test']


def test_empty_recipients_fall_back_to_the_sender(pg_dsn, env_file):
    enable(pg_dsn)
    seed_alert(pg_dsn, fingerprint='4' * 16)
    notify(pg_dsn, env_file)
    assert rows(pg_dsn, 'alert_critical')[0]['to'] == 'bildirim@example.test'
