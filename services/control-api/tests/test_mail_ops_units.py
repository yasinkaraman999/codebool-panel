"""Pure parts of mail operations: mailbox merge restore, RBL, API filters."""
import io
import json
import os
import shutil
import struct
import subprocess
import tarfile
from pathlib import Path

import pytest

import backup_helper as bh
import mail_ops_api
import mail_rbl


# ------------------------------------------------------------ mailbox restore
def test_mailbox_restore_path_validates_the_local_part():
    assert bh.mailbox_restore_path('info') == 'info/Maildir'
    assert bh.mailbox_restore_path('first.last-1') == 'first.last-1/Maildir'
    for bad in ('', '..', '.x', 'a/b', 'a..b', 'A', 'x' * 65, None, 'a b'):
        with pytest.raises(bh.BackupError):
            bh.mailbox_restore_path(bad)


def test_maildir_message_key_ignores_flags_and_size_fields():
    base = '1700000000.M1P2.host'
    assert bh.maildir_message_key(base + ',S=10,W=12:2,S') == base
    assert bh.maildir_message_key(base + ':2,RS') == base
    assert bh.maildir_message_key(base) == base
    for bad in ('', '.hidden', 'a/b'):
        assert bh.maildir_message_key(bad) == ''


def test_mailbox_member_filter_selects_only_that_maildir():
    roots = ['var/vmail/own.test']
    path = bh.mailbox_restore_path('info')
    assert bh.member_selected('var/vmail/own.test/info/Maildir/cur/m1', roots, path)
    assert bh.member_selected('var/vmail/own.test/info/Maildir', roots, path)
    assert not bh.member_selected('var/vmail/own.test/info2/Maildir/cur/m1', roots, path)
    assert not bh.member_selected('var/vmail/own.test/info/sieve/x', roots, path)
    assert not bh.member_selected('var/vmail/other.test/info/Maildir/cur/m1', roots, path)


def _msg(folder, sub, name, body=b'x'):
    path = Path(folder) / sub
    path.mkdir(parents=True, exist_ok=True)
    (path / name).write_bytes(body)


def test_merge_maildir_adds_missing_and_never_overwrites_or_deletes(tmp_path):
    src, dst = tmp_path / 'src', tmp_path / 'dst'
    _msg(src, 'cur', '1.M1.h,S=3:2,S', b'old')       # present in dst with other flags
    _msg(src, 'cur', '2.M2.h,S=3:2,', b'two')        # missing -> added
    _msg(src, 'new', '3.M3.h', b'three')             # missing -> added to new
    _msg(src / '.Sent', 'cur', '4.M4.h:2,S', b'sent')  # missing folder -> created
    (src / 'dovecot-uidlist').write_text('3 V1 N5\n')
    (src / 'cur' / 'evil').symlink_to('/etc/passwd')
    (src / 'subscriptions').write_text('Sent\nArchive\n')
    _msg(dst, 'cur', '1.M1.h,S=3:2,RS', b'live')     # flags changed since backup
    _msg(dst, 'cur', '9.M9.h:2,', b'newer')          # newer than backup: untouched
    (dst / 'subscriptions').write_text('Drafts\nSent\n')
    stats = bh.merge_maildir(src, dst)
    assert stats['added'] == 3 and stats['present'] == 1 and stats['ignored'] == 1
    assert stats['folders_created'] == 1 and stats['subscriptions'] == 1
    assert (dst / 'cur' / '1.M1.h,S=3:2,RS').read_bytes() == b'live'
    assert not (dst / 'cur' / '1.M1.h,S=3:2,S').exists()
    assert (dst / 'cur' / '9.M9.h:2,').read_bytes() == b'newer'
    assert (dst / 'cur' / '2.M2.h,S=3:2,').read_bytes() == b'two'
    assert (dst / 'new' / '3.M3.h').read_bytes() == b'three'
    assert (dst / '.Sent' / 'cur' / '4.M4.h:2,S').read_bytes() == b'sent'
    assert (dst / '.Sent' / 'tmp').is_dir() and not os.listdir(dst / 'tmp')
    assert not (dst / 'dovecot-uidlist').exists() and not (dst / 'cur' / 'evil').exists()
    assert (dst / 'subscriptions').read_text().splitlines() == ['Drafts', 'Sent', 'Archive']
    again = bh.merge_maildir(src, dst)
    assert again['added'] == 0 and again['present'] == 4


def test_merge_maildir_refuses_symlinked_destination_and_caps(tmp_path):
    src = tmp_path / 'src'
    _msg(src, 'cur', '1.M1.h:2,', b'a')
    _msg(src, 'cur', '2.M2.h:2,', b'b')
    real = tmp_path / 'elsewhere'
    real.mkdir()
    link = tmp_path / 'link'
    link.symlink_to(real)
    with pytest.raises(bh.BackupError):
        bh.merge_maildir(src, link)
    with pytest.raises(bh.BackupError):
        bh.merge_maildir(src, tmp_path / 'capped', max_files=1)
    with pytest.raises(bh.BackupError):
        bh.merge_maildir(tmp_path / 'missing', tmp_path / 'x')


def test_subscription_merge_keeps_version_header():
    lines, added = bh.merge_subscription_lines('V\t2\n\nINBOX\n', 'V\t2\n\nSent\nINBOX\n')
    assert lines == ['V\t2', '', 'INBOX', 'Sent'] and added == 1
    lines, added = bh.merge_subscription_lines('Sent\n', 'V\t2\n\nArchive\n')
    assert added == 0 and lines == ['Sent']
    lines, added = bh.merge_subscription_lines('', 'V\t2\n\nArchive\n')
    assert lines == ['V\t2', '', 'Archive'] and added == 1


@pytest.mark.skipif(not shutil.which('zstd'), reason='zstd not installed')
def test_extract_takes_only_the_mailbox_maildir(tmp_path):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.GNU_FORMAT) as tar:
        def add(name, data=b'm', kind=tarfile.REGTYPE, link=''):
            info = tarfile.TarInfo(name)
            info.type = kind
            info.linkname = link
            info.mode = 0o600
            if kind == tarfile.REGTYPE:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                tar.addfile(info)
        add('var/vmail/own.test/info/Maildir/cur/1.M1.h:2,S', b'keep')
        add('var/vmail/own.test/info/sieve/script', b'no')
        add('var/vmail/own.test/sales/Maildir/cur/2.M2.h:2,', b'no')
    plain = tmp_path / 'mail.tar'
    plain.write_bytes(raw.getvalue())
    archive = tmp_path / 'mail.tar.zst'
    subprocess.run(['zstd', '-q', '-o', str(archive), str(plain)], check=True)
    staging = tmp_path / 'staging'
    stats = bh.extract_chain_members([archive], ['var/vmail/own.test'], staging,
                                     path=bh.mailbox_restore_path('info'),
                                     executor=bh.SystemExecutor())
    assert stats['files'] == 1
    assert (staging / 'var/vmail/own.test/info/Maildir/cur/1.M1.h:2,S').read_bytes() == b'keep'
    assert not (staging / 'var/vmail/own.test/sales').exists()
    assert not (staging / 'var/vmail/own.test/info/sieve').exists()


def test_restore_mailbox_rejects_bad_input_before_touching_disk(tmp_path):
    state = bh.NullState()
    for options in ({'domain': 'Bad..', 'local_part': 'info', 'confirm': 'info'},
                    {'domain': 'own.test', 'local_part': '../x', 'confirm': '../x'},
                    {'domain': 'own.test', 'local_part': 'info', 'confirm': 'sales'}):
        result = bh.restore_mailbox(options, state=state, jail=tmp_path, root=tmp_path,
                                    spool=tmp_path / 'spool')
        assert result['status'] == 'failed' and result['error'] == 'invalid_input'
    assert not (tmp_path / 'spool').exists()
    assert 'restore-mailbox' in bh.VERBS


# ------------------------------------------------------------------------ RBL
def test_reverse_names():
    assert mail_rbl.reverse_name('1.2.3.4', 'zen.spamhaus.org') == '4.3.2.1.zen.spamhaus.org'
    v6 = mail_rbl.reverse_name('2001:db8::1', 'zen.spamhaus.org')
    assert v6.startswith('1.0.0.0.') and v6.endswith('.8.b.d.0.1.0.0.2.zen.spamhaus.org')
    assert len(v6.split('.')) == 32 + 3


def _response(query_id, rcode, addresses):
    flags = 0x8180 | rcode
    header = struct.pack('!HHHHHH', query_id, flags, 1, len(addresses), 0, 0)
    question = mail_rbl.build_query('4.3.2.1.zen.spamhaus.org', query_id)[12:]
    answers = b''
    for value in addresses:
        answers += b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes(
            int(part) for part in value.split('.'))
    return header + question + answers


def test_dns_packet_roundtrip_and_interpretation():
    packet = mail_rbl.build_query('4.3.2.1.zen.spamhaus.org', 0x1234)
    assert packet[:2] == b'\x12\x34' and packet.endswith(b'\x00\x00\x01\x00\x01')
    assert mail_rbl.parse_response(_response(0x1234, 0, ['127.0.0.2']), 0x1234) == (0, ['127.0.0.2'])
    with pytest.raises(ValueError):
        mail_rbl.parse_response(_response(1, 0, []), 2)
    assert mail_rbl.interpret_answer(3, []) == 'clean'
    assert mail_rbl.interpret_answer(0, []) == 'clean'
    assert mail_rbl.interpret_answer(0, ['127.0.0.2']) == 'listed'
    assert mail_rbl.interpret_answer(0, ['127.0.0.4', '127.0.0.10']) == 'listed'
    for refused in ('127.255.255.254', '127.255.255.252', '127.255.255.255'):
        assert mail_rbl.interpret_answer(0, [refused]) == 'refused'
    assert mail_rbl.interpret_answer(0, ['93.184.216.34']) == 'error'
    assert mail_rbl.interpret_answer(2, []) == 'error'
    assert mail_rbl.interpret_answer(5, []) == 'error'


def test_public_ips_keep_only_global_addresses():
    text = '10.0.0.5 192.0.43.8 127.0.0.1 172.17.0.1 fe80::1 2a01:4f8::2 192.168.1.2'
    assert mail_rbl.public_ips(text) == ['192.0.43.8', '2a01:4f8::2']


def test_check_summary_severity_and_ipv6_zones():
    answers = {'zen.spamhaus.org': (0, ['127.0.0.2']), 'bl.spamcop.net': (3, []),
               'b.barracudacentral.org': (3, []), 'psbl.surriel.com': (0, ['127.255.255.254'])}

    def lookup(name):
        for zone, answer in answers.items():
            if name.endswith(zone):
                return answer
        raise OSError('no answer')
    outcome = mail_rbl.check(ips=['192.0.43.8', '2a01:4f8::2'], lookup=lookup)
    zones_v6 = [row['zone'] for row in outcome['results'] if row['ip'] == '2a01:4f8::2']
    assert zones_v6 == ['zen.spamhaus.org']
    assert outcome['status'] == 'listed' and outcome['listed'] == 2
    v4 = next(item for item in outcome['per_ip'] if item['ip'] == '192.0.43.8')
    assert v4['listed'] == ['zen.spamhaus.org'] and v4['complete'] is False
    assert mail_rbl.severity_for(['zen.spamhaus.org']) == 'critical'
    assert mail_rbl.severity_for(['bl.spamcop.net']) == 'warning'
    assert mail_rbl.severity_for(['bl.spamcop.net', 'psbl.surriel.com']) == 'critical'
    down = mail_rbl.check(ips=['192.0.43.8'], lookup=lambda name: (_ for _ in ()).throw(OSError()))
    assert down['status'] == 'error' and down['error'] == 'resolver_unavailable'
    assert mail_rbl.check(ips=[], lookup=lookup)['error'] == 'no_public_ip'
    assert len(mail_rbl.fingerprint('1.2.3.4')) == 16


class FakeAlerts:
    def __init__(self):
        self.rows = {}

    def execute(self, sql, params=()):
        db = self

        class Result:
            def __init__(self, rows):
                self.rows = rows

            def fetchone(self):
                return self.rows[0] if self.rows else None

            def fetchall(self):
                return self.rows
        if sql.startswith('SELECT id FROM alerts WHERE fingerprint'):
            row = db.rows.get(params[0])
            return Result([row] if row and row['status'] != 'resolved' else [])
        if sql.startswith('INSERT INTO alerts'):
            db.rows[params[0]] = {'id': params[0], 'fingerprint': params[0], 'status': 'open',
                                  'severity': params[2], 'summary': params[3]}
            return Result([])
        if sql.startswith('UPDATE alerts SET summary'):
            db.rows[params[4]].update(severity=params[2], summary=params[0])
            return Result([])
        if "SET status='resolved'" in sql:
            db.rows[params[0]]['status'] = 'resolved'
            return Result([])
        if sql.startswith('SELECT id,fingerprint FROM alerts'):
            return Result([row for row in db.rows.values() if row['status'] != 'resolved'])
        raise AssertionError(sql)


def test_alert_opens_on_listing_and_resolves_only_after_complete_clean_check():
    db = FakeAlerts()
    ip = '192.0.43.8'
    listed = {'status': 'listed', 'ips': [ip],
              'per_ip': [{'ip': ip, 'listed': ['zen.spamhaus.org'], 'complete': True}]}
    assert mail_rbl.sync_alerts(db, listed) == [mail_rbl.fingerprint(ip)]
    row = db.rows[mail_rbl.fingerprint(ip)]
    assert row['severity'] == 'critical' and 'Spamhaus' in row['summary']
    refused = {'status': 'partial', 'ips': [ip],
               'per_ip': [{'ip': ip, 'listed': [], 'complete': False}]}
    mail_rbl.sync_alerts(db, refused)
    assert row['status'] == 'open'
    clean = {'status': 'clean', 'ips': [ip], 'per_ip': [{'ip': ip, 'listed': [], 'complete': True}]}
    mail_rbl.sync_alerts(db, clean)
    assert row['status'] == 'resolved'


def test_metrics_engine_does_not_adopt_rbl_alerts():
    metrics = (Path(__file__).resolve().parents[3] / 'ops' / 'cloudpanel-metrics.py').read_text()
    excluded = metrics.split("FROM alerts WHERE status <> 'resolved' AND rule NOT IN (", 1)[1]
    assert "'mail_rbl_listed'" in excluded.split(')', 1)[0]
    assert mail_rbl.RULE == 'mail_rbl_listed'


def test_rbl_env_overrides(monkeypatch):
    monkeypatch.setenv('CONTROL_RBL_RESOLVER', '127.0.0.1:5353')
    assert mail_rbl.resolver_address() == ('127.0.0.1', 5353)
    monkeypatch.setenv('CONTROL_RBL_RESOLVER', '10.0.0.2:53')
    assert mail_rbl.resolver_address() == ('10.0.0.2', 53)
    for bad in ('', 'no-port', 'host:notaport'):
        monkeypatch.setenv('CONTROL_RBL_RESOLVER', bad)
        assert mail_rbl.resolver_address() == mail_rbl.DEFAULT_RESOLVER
    monkeypatch.setenv('CONTROL_RBL_IPS', '192.0.43.8, 2a01:4f8::2 10.0.0.5')
    assert mail_rbl.detect_ips() == ['192.0.43.8', '2a01:4f8::2']


def test_main_without_once_shows_usage_and_returns_2(capsys):
    for argv in ([], ['--bogus'], ['--once', 'extra']):
        assert mail_rbl.main(argv) == 2
        captured = capsys.readouterr()
        assert 'mail_rbl.py --once' in captured.err
        assert captured.out == ''


def test_main_once_runs_timer_check_and_prints_one_json_line(monkeypatch, capsys):
    import database

    class FakeDB:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    db = FakeDB()
    calls = []
    monkeypatch.setattr(database, 'connect', lambda *a, **k: db)

    def fake_run_check(db_arg, trigger='timer'):
        calls.append((db_arg, trigger))
        return {'status': 'listed', 'listed': 2,
                'ips': ['192.0.43.8'],
                'results': [], 'per_ip': [], 'error': None}
    monkeypatch.setattr(mail_rbl, 'run_check', fake_run_check)

    assert mail_rbl.main(['--once']) == 0
    assert calls == [(db, 'timer')]
    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert len(lines) == 1 and captured.err == ''
    assert json.loads(lines[0]) == {
        'status': 'listed', 'listed': 2, 'ips': 1, 'error': None}


# ------------------------------------------------------------------- API pure
def test_filter_log_entries_scopes_by_sender_or_recipient_domain():
    rows = [{'from': 'a@own.test', 'to': 'x@far.test', 'status': 'sent', 'extra': 'drop'},
            {'from': 'x@far.test', 'to': 'B@OWN.TEST', 'status': 'sent'},
            {'from': 'x@far.test', 'to': 'y@sub.own.test', 'status': 'sent'},
            {'from': 'm@other.test', 'to': 'n@other.test', 'status': 'sent'}, 'junk']
    kept = mail_ops_api.filter_log_entries(rows, ['own.test'])
    assert len(kept) == 2 and 'extra' not in kept[0]
    assert len(mail_ops_api.filter_log_entries(rows, None)) == 4


def test_log_params_validation():
    assert mail_ops_api.log_params(24, None, ' Bob@X.test ', 10)['query'] == 'bob@x.test'
    for args in ((24, 'weird', None, 10), (24, None, 'a b', 10), (24, None, "x';--", 10)):
        with pytest.raises(mail_ops_api.HTTPException):
            mail_ops_api.log_params(*args)


def test_safe_job_result_hides_details():
    view = mail_ops_api.safe_job_result({
        'status': 'failed', 'error': 'rollback_failed', 'detail': '/var/vmail/x secret path',
        'merge': {'added': 2, 'present': 1}, 'phases': [{'name': 'verify'}]})
    assert view['error'] == 'restore_failed' and 'detail' not in view and 'phases' not in view
    ok = mail_ops_api.safe_job_result({'status': 'restored', 'merge': {'added': 3, 'present': 4},
                                       'warnings': ['doveadm failed']})
    assert ok['merge'] == {'added': 3, 'present': 4} and ok['warnings'] == 1
    assert mail_ops_api.domain_pattern('own.test') == '%"domain": "own.test"%'
