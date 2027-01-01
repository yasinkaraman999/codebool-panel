"""Pure parsers of the mail helper's queue and delivery-log verbs."""
import json
import time

import pytest

from conftest import load_helper

H = load_helper()


def test_parse_syslog_line_iso_and_bsd_formats():
    iso = H.parse_syslog_line('2026-12-17T10:00:01.123456+03:00 cp1 postfix/smtp[123]: '
                              'ABC123DEF: to=<x@y.com>, status=sent (250 ok)')
    assert iso[1] == 'postfix/smtp' and iso[2].startswith('ABC123DEF: to=')
    assert abs(iso[0] - 1797490801.123456) < 1
    now = time.mktime((2026, 12, 17, 12, 0, 0, 0, 0, -1))
    bsd = H.parse_syslog_line('Dec 17 10:00:01 cp1 postfix/qmgr[9]: ABC123DEF: from=<a@b.com>, '
                              'size=10, nrcpt=1 (queue active)', now)
    assert bsd[1] == 'postfix/qmgr' and time.localtime(bsd[0]).tm_year == 2026
    # A December line read in January belongs to the previous year.
    january = time.mktime((2027, 1, 2, 0, 0, 0, 0, 0, -1))
    assert time.localtime(H.parse_syslog_line(
        'Dec 31 23:00:00 h postfix/smtp[1]: x', january)[0]).tm_year == 2026
    assert H.parse_syslog_line('garbage') is None


def test_parse_journal_line_handles_text_and_byte_arrays():
    line = json.dumps({'__REALTIME_TIMESTAMP': '1700000000000000',
                       'SYSLOG_IDENTIFIER': 'postfix/smtp', 'MESSAGE': 'hello'})
    assert H.parse_journal_line(line) == (1700000000.0, 'postfix/smtp', 'hello')
    raw = json.dumps({'__REALTIME_TIMESTAMP': '1700000000000000',
                      'SYSLOG_IDENTIFIER': 'postfix/smtp', 'MESSAGE': list(b'hi')})
    assert H.parse_journal_line(raw)[2] == 'hi'
    assert H.parse_journal_line('not json') is None


EVENTS = [
    (100, 'postfix/qmgr', 'AAAA11111: from=<Alice@Own.test>, size=512, nrcpt=1 (queue active)'),
    (101, 'postfix/smtp', 'AAAA11111: to=<bob@remote.test>, relay=mx.remote.test[1.2.3.4]:25, '
                          'delay=1, delays=0/0/0/1, dsn=2.0.0, status=sent (250 2.0.0 Ok: queued)'),
    (102, 'postfix/qmgr', 'BBBB22222: from=<x@other.test>, size=10, nrcpt=1 (queue active)'),
    (103, 'postfix/lmtp', 'BBBB22222: to=<info@own.test>, relay=host[private/dovecot-lmtp], '
                          'delay=0.1, dsn=2.0.0, status=sent (250 2.0.0 Saved)'),
    (104, 'postfix/smtp', 'CCCC33333: to=<z@third.test>, relay=none, delay=300, '
                          'dsn=4.4.1, status=deferred (connect to mx.third.test: Connection timed out)'),
    (105, 'postfix/smtpd', 'NOQUEUE: reject: RCPT from unknown[5.6.7.8]: 554 5.7.1 '
                           '<v@victim.test>: Relay access denied; from=<s@spam.test> '
                           'to=<v@victim.test> proto=ESMTP helo=<x>'),
    (106, 'postfix/cleanup', 'DDDD44444: milter-reject: END-OF-MESSAGE from h[1.1.1.1]: '
                             '5.7.1 Spam message rejected; from=<s@spam.test> to=<info@own.test> '
                             'proto=ESMTP helo=<h>'),
    (107, 'postfix/smtp', 'EEEE55555: to=<q@far.test>, relay=none, dsn=4.4.7, '
                          'status=expired, returned to sender'),
    (108, 'dovecot', 'imap-login: Login: user=<info@own.test>'),
]


def test_delivery_rows_correlate_sender_and_classify_status():
    result = H.collect_delivery_rows(EVENTS, since=0)
    rows = {row['queue_id'] + row['to']: row for row in result['entries']}
    sent = rows['AAAA11111bob@remote.test']
    assert sent['from'] == 'alice@own.test' and sent['status'] == 'sent'
    assert sent['dsn'] == '2.0.0' and sent['relay'].startswith('mx.remote.test')
    assert rows['CCCC33333z@third.test']['status'] == 'deferred'
    assert 'timed out' in rows['CCCC33333z@third.test']['reason']
    rejected = rows['NOQUEUEv@victim.test']
    assert rejected['status'] == 'rejected' and rejected['from'] == 's@spam.test'
    assert rejected['reason'].startswith('<v@victim.test>: Relay access denied')
    assert rows['DDDD44444info@own.test']['status'] == 'rejected'
    # newest first
    assert [row['time'] for row in result['entries']] == sorted(
        [row['time'] for row in result['entries']], reverse=True)


def test_delivery_rows_domain_scope_status_query_and_window():
    own = H.collect_delivery_rows(EVENTS, since=0, domains=['own.test'])
    assert {row['queue_id'] for row in own['entries']} == {'AAAA11111', 'BBBB22222', 'DDDD44444'}
    assert all('own.test' in (row['from'] + row['to']) for row in own['entries'])
    assert H.collect_delivery_rows(EVENTS, since=0, domains=['nobody.test'])['entries'] == []
    deferred = H.collect_delivery_rows(EVENTS, since=0, status='deferred')
    assert [row['queue_id'] for row in deferred['entries']] == ['CCCC33333']
    found = H.collect_delivery_rows(EVENTS, since=0, query='bob@')
    assert [row['queue_id'] for row in found['entries']] == ['AAAA11111']
    windowed = H.collect_delivery_rows(EVENTS, since=104)
    assert min(row['time'] for row in windowed['entries']) >= 104
    limited = H.collect_delivery_rows(EVENTS, since=0, limit=2)
    assert len(limited['entries']) == 2 and limited['truncated'] is True


def test_log_query_validates_input(helper):
    with pytest.raises(H.HelperError):
        H.do_log_query({}, None, {'hours': 1000})
    with pytest.raises(H.HelperError):
        H.do_log_query({}, None, {'status': 'weird'})
    with pytest.raises(H.HelperError):
        H.do_log_query({}, None, {'query': 'a b;rm'})
    with pytest.raises(H.HelperError):
        H.do_log_query({}, None, {'domains': ['../etc']})


def test_postqueue_json_rows():
    text = '\n'.join([
        json.dumps({'queue_name': 'deferred', 'queue_id': '4FB2A1C3D', 'arrival_time': 1000,
                    'message_size': 2048, 'sender': 'a@own.test',
                    'recipients': [{'address': 'x@far.test',
                                    'delay_reason': 'connect to far.test: Connection refused'}]}),
        json.dumps({'queue_name': 'hold', 'queue_id': '9AB8C7D6E', 'arrival_time': 2000,
                    'message_size': 10, 'sender': '', 'recipients': [{'address': 'y@z.test'}]}),
        'not json', json.dumps({'queue_id': 'bad id!'}),
    ])
    items = H.parse_postqueue_json(text, now=3600)
    assert [item['id'] for item in items] == ['9AB8C7D6E', '4FB2A1C3D']
    deferred = items[1]
    assert deferred['queue'] == 'deferred' and deferred['size'] == 2048
    assert deferred['age_seconds'] == 2600 and 'refused' in deferred['reason']
    assert deferred['recipients'] == ['x@far.test'] and deferred['recipient_count'] == 1


def test_queue_command_is_exact_and_refuses_all(monkeypatch):
    monkeypatch.setattr(H, '_postfix_bin', lambda name: '/usr/sbin/' + name)
    assert H.queue_command('flush') == ['/usr/sbin/postqueue', '-f']
    assert H.queue_command('retry', '4FB2A1C3D') == ['/usr/sbin/postqueue', '-i', '4FB2A1C3D']
    assert H.queue_command('delete', '4FB2A1C3D') == ['/usr/sbin/postsuper', '-d', '4FB2A1C3D']
    assert H.queue_command('hold', '4FB2A1C3D')[1] == '-h'
    assert H.queue_command('release', '4FB2A1C3D')[1] == '-H'
    for bad in ('ALL', 'all', '-', '', None, '4FB2 1C3D', '../x', 'A' * 21):
        with pytest.raises(H.HelperError):
            H.queue_command('delete', bad)
    with pytest.raises(H.HelperError):
        H.queue_command('requeue-everything', '4FB2A1C3D')


def test_new_verbs_registered_and_read_only_verbs_skip_the_lock():
    for verb in ('queue-list', 'queue-action', 'log-query'):
        assert verb in H.VERBS
    assert set(H.LOCK_FREE_VERBS) == {'queue-list', 'log-query',
                                       # own lock: a certificate takes a while
                                       'names-apply', 'names-reload'}


def test_log_source_prefers_current_mail_log(tmp_path):
    current = tmp_path / 'mail.log'
    assert H.log_source(files=(str(tmp_path / 'mail.log.1'), str(current))) == 'journal'
    current.write_text('x\n')
    assert H.log_source(files=(str(tmp_path / 'mail.log.1'), str(current))) == 'file'
    assert H.log_source(now=time.time() + 10 * 86400,
                        files=(str(tmp_path / 'mail.log.1'), str(current))) == 'journal'
