"""Mail traffic parser: per-domain SMTP in/out and IMAP bytes from mail.log."""
import importlib.machinery
import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'ops' / 'cloudpanel-mailstats-job'


def load():
    loader = importlib.machinery.SourceFileLoader('mailstats_job', str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


ms = load()

LOG = """2026-11-23T08:22:15.646046+00:00 cp1 postfix/qmgr[1]: 22508101590: from=<a@remote.test>, size=591, nrcpt=1 (queue active)
2026-11-23T08:22:15.678621+00:00 cp1 postfix/lmtp[2]: 22508101590: to=<admin@acmehost.example>, relay=cp1[private/dovecot-lmtp], delay=4.6, dsn=2.0.0, status=sent (250 Saved)
2026-11-23T08:29:03.170686+00:00 cp1 postfix/qmgr[1]: D720610158E: from=<test@acmehost.example>, size=584, nrcpt=2 (queue active)
2026-11-23T08:29:04.401369+00:00 cp1 postfix/smtp[3]: D720610158E: to=<x@gmail.com>, relay=gmail[1.2.3.4]:25, dsn=2.0.0, status=sent (250 OK)
2026-11-23T09:29:04.401369+00:00 cp1 postfix/smtp[3]: D720610158E: to=<y@gmail.com>, relay=gmail[1.2.3.4]:25, dsn=2.0.0, status=sent (250 OK)
2026-11-23T09:30:00.000000+00:00 cp1 postfix/smtp[3]: D720610158E: to=<z@gmail.com>, relay=gmail[1.2.3.4]:25, dsn=4.0.0, status=deferred (try later)
2026-11-23T09:40:00.000000+00:00 cp1 dovecot: imap(test@acmehost.example)<123><abc>: Logged out in=150 out=2048 deleted=0
2026-11-23T09:41:00.000000+00:00 cp1 dovecot: imap(evil@bad domain)<1><x>: Logged out in=1 out=1
"""


def test_counts_in_out_and_imap_per_domain_and_hour():
    c = ms.Counter()
    for line in LOG.splitlines():
        c.feed(line)
    b = c.buckets
    assert b[('acmehost.example', '2026-11-23T08:00:00+00:00')] == [591, 584, 0, 1, 1]
    assert b[('acmehost.example', '2026-11-23T09:00:00+00:00')] == [0, 584, 2198, 0, 1]
    # remote senders are not charged, deferred deliveries are not counted,
    # malformed domains are dropped
    assert not any(k[0] in ('remote.test', 'gmail.com') for k in b)
    assert len(b) == 2


def test_hour_normalises_offsets_to_utc():
    assert ms.hour_of('2026-11-23T03:10:00.1+03:00 x') == '2026-11-23T00:00:00+00:00'
    assert ms.hour_of('garbage') is None


# Dovecot with info_log_path set: local time without a year, "Info: " prefix.
DOVECOT = """Dec 17 10:00:00 imap-login: Info: Login: user=<test@acmehost.example>, method=PLAIN, session=<abc>
Dec 17 10:05:00 imap(test@acmehost.example)<123><ab/c+d=>: Info: Disconnected: Logged out in=150 out=2048 deleted=0 expunged=0
Dec 17 10:06:00 imap(test@acmehost.example)<124><x>: Info: Disconnected: Connection closed (IDLE running for 1.0 + waiting input for 2.0 secs, 2 B in + 10 B out, state=wait-input) in=100 out=200 deleted=0
Dec 17 10:07:00 pop3(test@acmehost.example)<125><y>: Info: Disconnected: Logged out top=1/30, retr=2/4000, del=0/2, size=4500
Dec 17 10:08:00 lmtp(test@acmehost.example)<126><z>: Info: msgid=<a>: saved mail to INBOX
"""


def _now(ms, *args):
    return ms.datetime(*args).timestamp()


def test_dovecot_info_log_lines_are_counted(monkeypatch):
    monkeypatch.setattr(ms.time, 'time', lambda: _now(ms, 2026, 12, 17, 12))
    c = ms.Counter()
    for line in DOVECOT.splitlines():
        c.feed(line)
    hour = ms.datetime(2026, 12, 17, 10).astimezone(ms.timezone.utc).strftime('%Y-%m-%dT%H:00:00+00:00')
    assert c.buckets == {('acmehost.example', hour): [0, 0, 150 + 2048 + 300 + 4030, 0, 0]}


def test_dovecot_hour_picks_the_year():
    # read just after New Year: last year's line, whatever the host timezone
    late = ms.datetime(2026, 12, 31, 23).astimezone(ms.timezone.utc)
    assert ms.dovecot_hour('Dec 31 23:10:00 x', _now(ms, 2027, 1, 1, 1)) == \
        late.strftime('%Y-%m-%dT%H:00:00+00:00')
    assert ms.dovecot_hour('Jul  2 12:10:00 x', _now(ms, 2027, 7, 3)).startswith('2027-07-02')
    assert ms.dovecot_hour('Foo  2 12:10:00 x', _now(ms, 2027, 7, 3)) is None


def _follow(path, position, budget=1000):
    lines = []
    count, position = ms.follow(str(path), *position, budget, lines.append)
    assert count == len(lines)
    return lines, position


def test_follow_resumes_and_survives_both_rotation_styles(tmp_path):
    log = tmp_path / 'dovecot-info.log'
    assert ms.follow(str(log), None, None, 10, print) == (0, None)
    log.write_text('a\nb\npart')
    lines, pos = _follow(log, (None, None))
    assert lines == ['a', 'b']
    with log.open('a') as handle:
        handle.write('ial\n')
    lines, pos = _follow(log, pos)
    assert lines == ['partial']
    # rename + create
    with log.open('a') as handle:
        handle.write('last\n')
    log.rename(tmp_path / 'dovecot-info.log.1')
    log.write_text('new\n')
    lines, pos = _follow(log, pos)
    assert lines == ['last', 'new']
    assert _follow(log, pos)[0] == []
    # copytruncate
    log.write_text('t\n')
    assert _follow(log, pos)[0] == ['t']


def test_main_keeps_a_position_per_log(tmp_path, monkeypatch, capsys):
    mail, dovecot = tmp_path / 'mail.log', tmp_path / 'dovecot-info.log'
    mail.write_text(LOG)
    dovecot.write_text(DOVECOT)
    scripts = []
    monkeypatch.setattr(ms.time, 'time', lambda: _now(ms, 2026, 12, 17, 12))
    monkeypatch.setattr(ms, 'LOG', str(mail))
    monkeypatch.setattr(ms, 'DOVECOT_LOG', str(dovecot))
    monkeypatch.setattr(ms.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(ms, 'psql', lambda text: scripts.append(text) or 'null')
    assert ms.main() == 0
    assert 'VALUES (true,%d,%d,%d,%d,now())' % (
        mail.stat().st_ino, len(LOG), dovecot.stat().st_ino, len(DOVECOT)) in scripts[-1]
    # Without Dovecot's file the stored position is kept.
    dovecot.unlink()
    assert ms.main() == 0
    assert ',NULL,NULL,now())' in scripts[-1] and 'coalesce(EXCLUDED.dovecot_inode' in scripts[-1]


def test_job_reads_the_file_dovecot_is_configured_to_write():
    template = (SCRIPT.parent / 'mail-server' / 'templates' / 'dovecot.conf').read_text()
    assert 'info_log_path = %s\n' % ms.DOVECOT_LOG in template


def test_migration_076_only_adds_nullable_columns():
    sql = (SCRIPT.parents[1] / 'services' / 'control-api' / 'migrations'
           / '076_mail_stats_dovecot.sql').read_text()
    assert sql.count('ADD COLUMN IF NOT EXISTS') == 2
    assert 'bigint NOT NULL' not in sql and 'DEFAULT' not in sql
    assert 'VALUES (76) ON CONFLICT (version) DO NOTHING' in sql
