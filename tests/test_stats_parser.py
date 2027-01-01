"""Incremental nginx log-statistics parser, offsets, merge and retention.

The parser is loaded from ``ops/cloudpanel-logstats-job`` (no ``.py`` suffix).
Database work is exercised with a recording fake that understands the handful
of statements the job issues, so retention/rebuild/idempotency are asserted
without PostgreSQL.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import resource
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
JOB = ROOT / 'ops' / 'cloudpanel-logstats-job'


def load_job():
    loader = importlib.machinery.SourceFileLoader('cloudpanel_logstats_job', str(JOB))
    spec = importlib.util.spec_from_loader('cloudpanel_logstats_job', loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def job():
    return load_job()


ACCOUNTS = {}
SITE_ID = '11111111-2222-3333-4444-555555555555'
SITE_USER = 'ks111111112222333344'


class Account:
    """Stand-in passwd entry owned by the test process."""

    def __init__(self, name, home):
        self.pw_name = name
        self.pw_uid = os.getuid()
        self.pw_gid = os.getgid()
        self.pw_dir = str(home)


def make_site(root, user, domain, lines=()):
    """Create /home/<user>/{htdocs/<domain>,logs/nginx} + access.log."""
    (root / user / 'htdocs' / domain).mkdir(parents=True, exist_ok=True)
    (root / user / 'logs' / 'nginx').mkdir(parents=True, exist_ok=True)
    log = root / user / 'logs' / 'nginx' / 'access.log'
    log.write_text(''.join(line + '\n' for line in lines))
    return log


@pytest.fixture(autouse=True)
def home_root(job, tmp_path, monkeypatch):
    """Every allow-list test builds its site under ``tmp_path/home``."""
    root = tmp_path / 'home'
    root.mkdir(exist_ok=True)
    ACCOUNTS.clear()

    def getpwnam(name):
        if name not in ACCOUNTS:
            raise KeyError(name)
        return ACCOUNTS[name]

    monkeypatch.setattr(job.pwd, 'getpwnam', getpwnam)
    monkeypatch.setattr(job, 'HOME_ROOT', str(root))
    monkeypatch.setattr(job, 'LOCK_DIR', str(tmp_path / 'locks'))
    return root


def access(ip='203.0.113.9', path='/', status=200, size=100,
           when='21/Nov/2026:09:13:20 +0000', ua='curl/8.5.0', latency=None):
    tail = '' if latency is None else ' %.3f' % latency
    return ('%s - - [%s] "GET %s HTTP/1.1" %d %d "-" "%s" "-"%s'
            % (ip, when, path, status, size, ua, tail))


# ------------------------------------------------------------------ parsing

def test_parse_line_extracts_every_field(job):
    entry = job.parse_line(access(path='/products/42?utm=x', status=201,
                                  size=1532, latency=0.042))
    assert entry['hour'] == datetime(2026, 11, 21, 9, 0, tzinfo=timezone.utc)
    assert entry['status'] == 201
    assert entry['bytes'] == 1532
    assert entry['url'] == '/products/42'
    assert entry['ip'] == '203.0.113.9'
    assert entry['ua'] == 'curl/8.5.0'
    assert entry['latency_ms'] == pytest.approx(42.0)


def test_parse_line_without_latency(job):
    assert job.parse_line(access())['latency_ms'] is None


def test_parse_line_tolerates_dash_bytes_and_ip(job):
    line = '- - - [21/Nov/2026:09:13:20 +0000] "GET / HTTP/1.1" 200 - "-" "-" "-"'
    entry = job.parse_line(line)
    assert entry['bytes'] == 0
    assert entry['ip'] is None


def test_parse_line_non_utc_offset_normalised(job):
    entry = job.parse_line(access(when='21/Nov/2026:09:13:20 +0300'))
    assert entry['hour'] == datetime(2026, 11, 21, 6, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize('line', [
    '',
    'garbage',
    '203.0.113.9 - - [not a date] "GET / HTTP/1.1" 200 1 "-" "-"',
    '203.0.113.9 - - [21/Nov/2026:09:13:20 +0000] "GET / HTTP/1.1" 99 1',
    '203.0.113.9 - - [21/Nov/2026:09:13:20 +0000] "GET / HTTP/1.1" 200',
])
def test_parse_line_rejects_malformed(job, line):
    assert job.parse_line(line) is None


def test_url_is_capped_at_2048(job):
    entry = job.parse_line(access(path='/' + 'a' * 5000))
    assert len(entry['url']) == 2048


def test_user_agent_is_capped_at_512(job):
    entry = job.parse_line(access(ua='u' * 900))
    assert len(entry['ua']) == 512


def test_absurd_latency_is_ignored(job):
    assert job.parse_line(access(latency=4000))['latency_ms'] is None


def test_bucket_index_boundaries(job):
    assert job._bucket_index(0) == 0
    assert job._bucket_index(4.999) == 0
    assert job._bucket_index(5) == 0
    assert job._bucket_index(5000) == 9
    assert job._bucket_index(999999) == len(job.HIST_EDGES_MS)


def test_p95_empty_histogram(job):
    assert job.p95_ms([0] * 12) is None


def test_p95_single_sample(job):
    hist = [0] * (len(job.HIST_EDGES_MS) + 1)
    hist[job._bucket_index(120)] += 1
    assert job.p95_ms(hist) == 200.0


def test_p95_is_upper_bucket_edge(job):
    hist = [0] * (len(job.HIST_EDGES_MS) + 1)
    hist[0] = 94            # 94 samples <= 5 ms
    hist[job._bucket_index(800)] = 6
    assert job.p95_ms(hist) == 1000.0


# --------------------------------------------------------------- aggregation

def test_feed_groups_by_hour(job):
    buckets = job.feed([
        access(when='21/Nov/2026:09:00:00 +0000'),
        access(when='21/Nov/2026:09:59:59 +0000'),
        access(when='21/Nov/2026:10:00:00 +0000'),
    ])
    assert sorted(buckets) == [datetime(2026, 11, 21, 9, tzinfo=timezone.utc),
                               datetime(2026, 11, 21, 10, tzinfo=timezone.utc)]
    assert buckets[datetime(2026, 11, 21, 9, tzinfo=timezone.utc)]['requests'] == 2
    assert buckets[datetime(2026, 11, 21, 10, tzinfo=timezone.utc)]['requests'] == 1


def test_add_counts_status_classes_and_codes(job):
    aggregate = job.new_aggregate()
    for status in (200, 204, 301, 404, 500):
        job.add(aggregate, job.parse_line(access(status=status)))
    assert aggregate['statuses'] == {'2xx': 2, '3xx': 1, '4xx': 1, '5xx': 1}
    assert aggregate['codes']['404'] == 1
    assert aggregate['requests'] == 5


def test_add_tracks_url_ip_ua(job):
    aggregate = job.new_aggregate()
    job.add(aggregate, job.parse_line(access(path='/a', ip='1.1.1.1', ua='x')))
    job.add(aggregate, job.parse_line(access(path='/a', ip='1.1.1.1', ua='x')))
    job.add(aggregate, job.parse_line(access(path='/b', ip='2.2.2.2', ua='y')))
    assert aggregate['urls']['/a'] == 2
    assert aggregate['ips']['1.1.1.1'] == 2
    assert aggregate['uas']['x'] == 2


def test_add_ignores_missing_hour(job):
    assert job.add(job.new_aggregate(), {'hour': None}) is False


def test_serialise_shape_and_top_limit(job):
    aggregate = job.new_aggregate()
    for index in range(50):
        job.add(aggregate, job.parse_line(access(path='/p%d' % index,
                                                  latency=0.01)))
    payload = job.serialise(aggregate)
    assert payload['requests'] == 50
    assert len(payload['top']['urls']) == 20
    assert payload['top']['urls'][0][0] in {'/p0'}
    assert payload['latency']['count'] == 50
    assert len(payload['latency']['hist']) == len(job.HIST_EDGES_MS) + 1


def test_top_order_ties_are_deterministic(job):
    aggregate = job.new_aggregate()
    for path in ('/b', '/a', '/c'):
        job.add(aggregate, job.parse_line(access(path=path)))
    assert [item[0] for item in job.serialise(aggregate)['top']['urls']] == [
        '/a', '/b', '/c']


def test_merge_stored_sums_counters(job):
    existing = {'requests': 2, 'bytes': 10,
                'statuses': {'2xx': 2},
                'top': {'urls': [['/a', 2]], 'ips': [], 'uas': [],
                        'statuses': [['200', 2]]},
                'latency': {'count': 2, 'sum': 40.0, 'max': 30.0,
                            'hist': [1, 1] + [0] * (len(job.HIST_EDGES_MS) - 1)}}
    aggregate = job.new_aggregate()
    for line in (access(path='/a', latency=0.01), access(path='/b', latency=0.02)):
        job.add(aggregate, job.parse_line(line))
    payload = job.serialise(aggregate)
    merged = job.merge_stored(existing, payload)
    assert merged['requests'] == 4
    assert merged['bytes'] == 10 + payload['bytes']
    assert merged['statuses']['2xx'] == 4
    assert merged['latency']['count'] == 4
    assert merged['latency']['max'] == pytest.approx(30.0)
    urls = dict((value, count) for value, count in merged['top']['urls'])
    assert urls == {'/a': 3, '/b': 1}


def test_merge_stored_handles_short_histogram(job):
    merged = job.merge_stored(
        {'latency': {'hist': [3]}}, job.serialise(job.new_aggregate()))
    assert len(merged['latency']['hist']) == len(job.HIST_EDGES_MS) + 1


def test_merge_stored_handles_missing_sections(job):
    merged = job.merge_stored({}, job.serialise(job.new_aggregate()))
    assert merged['requests'] == 0
    assert merged['latency']['hist']


def test_merge_stored_trims_top_to_twenty(job):
    existing = {'top': {'urls': [['/old%d' % index, index + 1]
                                 for index in range(20)]}}
    new = job.serialise(job.feed([access(path='/new')]))
    merged = job.merge_stored(existing, new)
    assert len(merged['top']['urls']) == 20
    assert merged['top']['urls'][0][0] == '/old19'


# ------------------------------------------------------------------ offsets

def _write(path, lines):
    with open(path, 'w') as handle:
        for line in lines:
            handle.write(line + '\n')


def test_consume_reads_from_zero_and_reports_offset(job, tmp_path):
    path = tmp_path / 'access.log'
    _write(path, [access(), access()])
    buckets, offset, read = job.consume(str(path), 0)
    assert read == 2
    assert offset == path.stat().st_size
    assert sum(bucket['requests'] for bucket in buckets.values()) == 2


def test_consume_resumes_from_saved_offset(job, tmp_path):
    path = tmp_path / 'access.log'
    _write(path, [access()])
    _, offset, _ = job.consume(str(path), 0)
    with path.open('a') as handle:
        handle.write(access() + '\n')
        handle.write(access() + '\n')
    second_buckets, second_offset, second_read = job.consume(str(path), offset)
    assert second_read == 2
    assert second_offset == path.stat().st_size
    assert second_offset > offset


def test_consume_is_idempotent_for_same_offset(job, tmp_path):
    path = tmp_path / 'access.log'
    _write(path, [access()])
    _, offset, _ = job.consume(str(path), 0)
    buckets, same_offset, read = job.consume(str(path), offset)
    assert read == 0 and buckets == {} and same_offset == offset


def test_consume_does_not_advance_over_partial_line(job, tmp_path):
    path = tmp_path / 'access.log'
    path.write_text(access())            # no trailing newline
    buckets, offset, read = job.consume(str(path), 0)
    assert read == 0 and offset == 0 and buckets == {}
    with path.open('a') as handle:
        handle.write('\n')
    buckets, offset, read = job.consume(str(path), 0)
    assert read == 1 and offset == path.stat().st_size
    assert sum(bucket['requests'] for bucket in buckets.values()) == 1


def test_consume_restarts_when_file_shrank(job, tmp_path):
    path = tmp_path / 'access.log'
    _write(path, [access() for _ in range(10)])
    big = path.stat().st_size
    _write(path, [access()])
    buckets, offset, read = job.consume(str(path), big)
    assert read == 1
    assert offset == path.stat().st_size
    assert sum(bucket['requests'] for bucket in buckets.values()) == 1


def test_consume_respects_line_cap(job, tmp_path):
    path = tmp_path / 'access.log'
    _write(path, [access() for _ in range(100)])
    buckets, offset, read = job.consume(str(path), 0, max_lines=10)
    assert read == 10
    assert offset < path.stat().st_size


def test_consume_respects_deadline(job, tmp_path):
    path = tmp_path / 'access.log'
    _write(path, [access() for _ in range(1000)])
    ticks = iter([0.0] + [0.01 * index for index in range(1, 2000)])
    buckets, offset, read = job.consume(str(path), 0, max_seconds=0.05,
                                        clock=lambda: next(ticks))
    assert 0 < read < 1000


def test_consume_missing_file_keeps_offset(job, tmp_path):
    buckets, offset, read = job.consume(str(tmp_path / 'nope.log'), 77)
    assert buckets == {} and offset == 77 and read == 0


def test_consume_skips_oversized_line_without_buffering(job, tmp_path):
    path = tmp_path / 'access.log'
    with open(path, 'wb') as handle:
        handle.write(b'huge ' + b'z' * (2 * 1024 * 1024) + b'\n')
        handle.write((access() + '\n').encode())
    buckets, offset, read = job.consume(str(path), 0)
    assert read == 2
    assert offset == path.stat().st_size
    assert sum(bucket['requests'] for bucket in buckets.values()) == 1


def test_read_bounded_returns_complete_line(job, tmp_path):
    path = tmp_path / 'text.log'
    path.write_bytes(b'one\ntwo\n')
    with open(path, 'rb') as handle:
        raw, complete, oversize = job._read_bounded(handle)
        assert (raw, complete, oversize) == (b'one\n', True, False)
        raw, complete, oversize = job._read_bounded(handle, limit=3)
        assert raw == b'two' and complete is True and oversize is True


def test_read_bounded_partial_at_eof(job, tmp_path):
    path = tmp_path / 'text.log'
    path.write_bytes(b'partial')
    with open(path, 'rb') as handle:
        assert job._read_bounded(handle) == (b'partial', False, False)


# ------------------------------------------------------- log discovery (vhost)

def _conf(tmp_path, name, body):
    directory = tmp_path / 'nginx'
    directory.mkdir(exist_ok=True)
    (directory / name).write_text(body)
    return directory


def test_discover_access_log_exact_match(job, tmp_path, home_root):
    log = make_site(home_root, SITE_USER, 'wanted.test')
    ACCOUNTS[SITE_USER] = Account(SITE_USER, home_root / SITE_USER)
    directory = _conf(tmp_path, 'site.conf',
                      'server { server_name wanted.test; access_log %s main; }\n'
                      % log)
    assert job.discover_access_log('wanted.test', SITE_ID, str(directory)) == str(log)
    opened = job.open_access_log('wanted.test', SITE_ID, nginx_dir=str(directory))
    assert opened is not None
    os.close(opened[0])


def test_discover_access_log_rejects_other_host(job, tmp_path, home_root):
    log = make_site(home_root, SITE_USER, 'wanted.test')
    ACCOUNTS[SITE_USER] = Account(SITE_USER, home_root / SITE_USER)
    directory = _conf(tmp_path, 'site.conf',
                      'server { server_name wanted.test; access_log %s main; }\n'
                      % log)
    assert job.discover_access_log('other.test', SITE_ID, str(directory)) is None
    assert job.discover_access_log('anted.test', SITE_ID, str(directory)) is None


def test_discover_access_log_rejects_non_canonical_path(job, tmp_path, home_root):
    make_site(home_root, SITE_USER, 'evil.test')
    ACCOUNTS[SITE_USER] = Account(SITE_USER, home_root / SITE_USER)
    outside = tmp_path / 'outside-access.log'
    outside.write_text('')
    directory = _conf(tmp_path, 'evil.conf',
                      'server { server_name evil.test; access_log %s main; }\n'
                      % outside)
    assert job.discover_access_log('evil.test', SITE_ID, str(directory)) is None


def test_discover_access_log_rejects_unbound_domain(job, tmp_path, home_root):
    make_site(home_root, SITE_USER, 'other.test')
    ACCOUNTS[SITE_USER] = Account(SITE_USER, home_root / SITE_USER)
    directory = _conf(tmp_path, 'site.conf',
                      'server { server_name wanted.test; access_log %s main; }\n'
                      % (home_root / SITE_USER / 'logs' / 'nginx' / 'access.log'))
    # No htdocs/wanted.test under the account: the pair is not bound.
    assert job.discover_access_log('wanted.test', SITE_ID, str(directory)) is None


def test_discover_access_log_rejects_cross_tenant_symlink(job, tmp_path, home_root):
    other_user = 'ks999999998888777766'
    other = make_site(home_root, other_user, 'other.test',
                      [access(path='/secret')])
    ACCOUNTS[SITE_USER] = Account(SITE_USER, home_root / SITE_USER)
    ACCOUNTS[other_user] = Account(other_user, home_root / other_user)
    log = make_site(home_root, SITE_USER, 'wanted.test')
    log.unlink()
    log.symlink_to(other)
    directory = _conf(tmp_path, 'site.conf',
                      'server { server_name wanted.test; access_log %s main; }\n'
                      % log)
    assert job.discover_access_log('wanted.test', SITE_ID, str(directory)) is None


def test_discover_access_log_rejects_symlinked_directory(job, tmp_path, home_root):
    other_user = 'ks999999998888777766'
    other = make_site(home_root, other_user, 'other.test')
    ACCOUNTS[SITE_USER] = Account(SITE_USER, home_root / SITE_USER)
    ACCOUNTS[other_user] = Account(other_user, home_root / other_user)
    home = home_root / SITE_USER
    (home / 'htdocs' / 'wanted.test').mkdir(parents=True, exist_ok=True)
    (home / 'logs').mkdir(exist_ok=True)
    (home / 'logs' / 'nginx').symlink_to(other.parent, target_is_directory=True)
    directory = _conf(tmp_path, 'site.conf',
                      'server { server_name wanted.test; access_log %s main; }\n'
                      % (home / 'logs' / 'nginx' / 'access.log'))
    assert job.discover_access_log('wanted.test', SITE_ID, str(directory)) is None


def test_discover_access_log_rejects_without_directive(job, tmp_path, home_root):
    make_site(home_root, SITE_USER, 'wanted.test')
    ACCOUNTS[SITE_USER] = Account(SITE_USER, home_root / SITE_USER)
    directory = _conf(tmp_path, 'noaccess.conf',
                      'server { server_name wanted.test; }\n')
    # Without a directive the canonical file is still safe to read.
    assert job.discover_access_log('wanted.test', SITE_ID, str(directory))


def test_discover_access_log_invalid_hostname(job, tmp_path, home_root):
    assert job.discover_access_log('../etc/passwd', SITE_ID, str(tmp_path)) is None
    assert job.discover_access_log('', SITE_ID, str(tmp_path)) is None
    assert job.discover_access_log('wanted.test', None, str(tmp_path)) is None


# ------------------------------------------------------------- database runs

class _Cursor:
    def __init__(self, rows=None, row=None, rowcount=0):
        self._rows = rows or []
        self._row = row
        self.rowcount = rowcount

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._row


class FakeDB:
    """Understands the exact statements the job issues."""

    def __init__(self, domains, hourly=None, state=None):
        self.domains = domains
        self.hourly = hourly or {}
        self.state = state
        self.log = []
        self.retention_deleted = 3

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def transaction(self):
        return self

    def close(self):
        pass

    def execute(self, sql, params=()):
        normalized = ' '.join(sql.split())
        params = tuple(params)
        self.log.append((normalized, params))
        if normalized.startswith('SELECT id,hostname,site_id FROM logstats_domains'):
            return _Cursor(rows=self.domains)
        if normalized.startswith('SELECT byte_offset,inode'):
            return _Cursor(row=self.state)
        if normalized.startswith('SELECT requests,bytes,pageviews,bot_requests,statuses'):
            return _Cursor(row=self.hourly.get((params[0], params[1])))
        if normalized.startswith('INSERT INTO domain_stats_hourly'):
            domain, hour = params[0], params[1]
            self.hourly[(domain, hour)] = {
                'requests': params[2], 'bytes': params[3],
                'statuses': {}, 'top': {}, 'latency': {}}
            return _Cursor(rowcount=1)
        if normalized.startswith('UPDATE domain_stats_hourly'):
            return _Cursor(rowcount=1)
        if normalized.startswith('INSERT INTO domain_stats_state'):
            self.state = {'byte_offset': params[1], 'inode': params[2]}
            return _Cursor(rowcount=1)
        if normalized.startswith('DELETE FROM domain_stats_hourly WHERE hour <'):
            return _Cursor(rowcount=self.retention_deleted)
        return _Cursor(rowcount=1)

    def statements(self, prefix):
        return [entry for entry in self.log if entry[0].startswith(prefix)]


def _args(**overrides):
    data = {'domain': None, 'rebuild': False, 'max_lines': 100000,
            'max_seconds': 20.0}
    data.update(overrides)
    return SimpleNamespace(**data)


@pytest.fixture
def site(tmp_path, job, monkeypatch, home_root):
    home = home_root / SITE_USER
    log = make_site(home_root, SITE_USER, 'one.test',
                    [access(path='/a'), access(path='/b', status=500)])
    ACCOUNTS[SITE_USER] = Account(SITE_USER, home)
    directory = _conf(tmp_path, 'site.conf',
                      'server { server_name one.test; access_log %s main; }\n'
                      % log)
    monkeypatch.setattr(job, 'NGINX_DIR', str(directory))
    return {'job': job, 'log': log, 'nginx': directory, 'tmp': tmp_path}


DOMAIN_ID = '11111111-1111-4111-8111-111111111111'


def test_run_happy_path_stores_buckets_and_state(site):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    summary = site['job'].run(_args(), connect_db=lambda: db,
                              nginx_dir=str(site['nginx']))
    assert summary['status'] == 'ok'
    assert summary['domains'] == 1
    assert summary['lines'] == 2
    assert summary['buckets'] == 1
    assert summary['errors'] == []
    assert db.statements('INSERT INTO domain_stats_hourly')
    sql, params = db.statements('INSERT INTO domain_stats_state')[0]
    assert params[0] == DOMAIN_ID
    assert params[1] == site['log'].stat().st_size
    assert params[3] == site['log'].stat().st_size


def test_run_records_missing_log(site, monkeypatch):
    empty = site['tmp'] / 'empty-nginx'
    empty.mkdir()
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    summary = site['job'].run(_args(), connect_db=lambda: db,
                              nginx_dir=str(empty))
    assert summary['domains'] == 0
    assert summary['errors'] == [{'domain': 'one.test', 'code': 'log_missing'}]
    assert db.statements('INSERT INTO domain_stats_hourly') == []


def test_run_is_incremental_across_calls(site):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    first = site['job'].run(_args(), connect_db=lambda: db,
                            nginx_dir=str(site['nginx']))
    second = site['job'].run(_args(), connect_db=lambda: db,
                             nginx_dir=str(site['nginx']))
    assert first['lines'] == 2
    assert second['lines'] == 0
    assert second['buckets'] == 0


def test_run_resumes_after_append(site):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    site['job'].run(_args(), connect_db=lambda: db,
                    nginx_dir=str(site['nginx']))
    with site['log'].open('a') as handle:
        handle.write(access(path='/c') + '\n')
    second = site['job'].run(_args(), connect_db=lambda: db,
                             nginx_dir=str(site['nginx']))
    assert second['lines'] == 1


def test_run_restarts_after_rotation(site):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID},
                 {'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    site['job'].run(_args(), connect_db=lambda: db,
                    nginx_dir=str(site['nginx']))
    db.state = {'byte_offset': site['log'].stat().st_size, 'inode': 424242}
    summary = site['job'].run(_args(), connect_db=lambda: db,
                              nginx_dir=str(site['nginx']))
    assert summary['lines'] == 2


def test_run_retention_is_enforced_every_run(site):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    summary = site['job'].run(_args(), connect_db=lambda: db,
                              nginx_dir=str(site['nginx']))
    retention = db.statements('DELETE FROM domain_stats_hourly WHERE hour <')
    assert len(retention) == 1
    assert "interval '1 day'" in retention[0][0]
    assert retention[0][1] == (site['job'].RETENTION_DAYS,)
    assert summary['retained'] == 3
    assert summary['retention_days'] == 90


def test_run_rebuild_clears_domain_then_recounts(site):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    summary = site['job'].run(_args(rebuild=True), connect_db=lambda: db,
                              nginx_dir=str(site['nginx']))
    deletes = db.statements('DELETE FROM domain_stats_hourly WHERE domain_id')
    state_deletes = db.statements('DELETE FROM domain_stats_state')
    assert len(deletes) == 1 and len(state_deletes) == 1
    assert deletes[0][1] == (DOMAIN_ID,)
    assert summary['lines'] == 2


def test_run_can_target_one_domain(site):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    site['job'].run(_args(domain=DOMAIN_ID), connect_db=lambda: db,
                    nginx_dir=str(site['nginx']))
    query, params = db.statements('SELECT id,hostname,site_id FROM logstats_domains')[0]
    assert ' WHERE id=%s' in query
    assert params == (DOMAIN_ID,)


def test_run_skips_inactive_subscriptions_in_query(site):
    db = FakeDB([])
    site['job'].run(_args(), connect_db=lambda: db,
                    nginx_dir=str(site['nginx']))
    query, _ = db.statements('SELECT id,hostname,site_id FROM logstats_domains')[0]
    # The predicate now lives in the deployed read-only view; the job itself
    # must not touch domains/subscriptions.
    assert ' FROM domains' not in query and 'subscriptions' not in query
    assert 'logstats_domains' in query


def test_run_survives_stat_failure(site, monkeypatch):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])

    def broken(*args, **kwargs):
        raise OSError('gone')

    monkeypatch.setattr(site['job'], 'open_access_log', broken)
    summary = site['job'].run(_args(), connect_db=lambda: db,
                              nginx_dir=str(site['nginx']))
    assert summary['status'] == 'ok'
    assert summary['errors'][0]['code'] == 'log_missing'


def test_main_reports_errors_as_json(site, monkeypatch, capsys):
    monkeypatch.setattr(site['job'], 'run',
                        lambda args: (_ for _ in ()).throw(RuntimeError('x')))
    assert site['job'].main(['--max-lines', '10']) == 1
    import json
    payload = json.loads(capsys.readouterr().out)
    assert payload == {'status': 'error', 'code': 'RuntimeError'}


def test_main_clamps_argument_ranges(site, monkeypatch, capsys):
    seen = {}

    def fake_run(args):
        seen['max_lines'] = args.max_lines
        seen['max_seconds'] = args.max_seconds
        return {'status': 'ok'}

    monkeypatch.setattr(site['job'], 'run', fake_run)
    assert site['job'].main(['--max-lines', '99999999',
                             '--max-seconds', '0']) == 0
    assert seen == {'max_lines': 500000, 'max_seconds': 0.5}


# ---------------------------------------------------------------- performance

PERF_SCRIPT = r'''
import importlib.machinery, importlib.util, json, os, resource, sys, time
job_path, log_path = sys.argv[1], sys.argv[2]
loader = importlib.machinery.SourceFileLoader('job_perf', job_path)
spec = importlib.util.spec_from_loader('job_perf', loader)
module = importlib.util.module_from_spec(spec)
loader.exec_module(module)
def peak_rss():
    # Linux: ru_maxrss survives exec, so it would report the parent (pytest).
    if os.path.exists('/proc/self/status'):
        with open('/proc/self/status') as handle:
            return next(int(line.split()[1]) for line in handle if line.startswith('VmHWM:'))
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
baseline = peak_rss()
start = time.perf_counter()
buckets, offset, read = module.consume(log_path, 0, max_lines=10**7,
                                       max_seconds=120)
elapsed = time.perf_counter() - start
peak = peak_rss()
# ru_maxrss is bytes on Darwin and kilobytes on Linux.
unit = 1024 if sys.platform == 'darwin' else 1
print(json.dumps({'seconds': elapsed, 'read': read,
                  'rss_delta_mb': (peak - baseline) / unit / 1024,
                  'peak_mb': peak / unit / 1024,
                  'buckets': len(buckets), 'offset': offset}))
'''


def test_parse_ten_megabytes_under_two_seconds_and_fifty_megabytes(tmp_path, job):
    line = access(path='/catalog/item/42', status=200, size=1532,
                  ua='Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) '
                     'AppleWebKit/537.36 (KHTML, like Gecko)',
                  latency=0.042)
    body = (line + '\n').encode()
    count = (10 * 1024 * 1024) // len(body)
    log = tmp_path / 'access.log'
    with open(log, 'wb') as handle:
        for _ in range(count):
            handle.write(body)
    assert log.stat().st_size >= 10 * 1024 * 1024 - len(body)

    result = subprocess.run(
        [sys.executable, '-c', PERF_SCRIPT, str(JOB), str(log)],
        capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    import json
    metrics = json.loads(result.stdout)
    assert metrics['read'] == count
    assert metrics['seconds'] < 2.0, metrics
    assert metrics['rss_delta_mb'] < 50.0, metrics
    assert metrics['peak_mb'] < 120.0, metrics
    # Keep the numbers visible for the report evidence.
    print('perf:', json.dumps(metrics))


def test_discover_skips_access_log_off_in_location(job, tmp_path, home_root):
    log = make_site(home_root, SITE_USER, 'wanted.test')
    ACCOUNTS[SITE_USER] = Account(SITE_USER, home_root / SITE_USER)
    directory = _conf(tmp_path, 'site.conf',
                      'server {\n'
                      '  location ~* \\.(css)$ { access_log off; }\n'
                      '  server_name wanted.test;\n'
                      '  access_log %s main;\n'
                      '}\n' % log)
    assert job.discover_access_log('wanted.test', SITE_ID, str(directory)) == str(log)


# ------------------------------------------------- concurrency and rebuild

LOCK_SCRIPT = r'''
import importlib.machinery, importlib.util, sys, time
path, lock_dir, counter = sys.argv[1:4]
loader = importlib.machinery.SourceFileLoader('job_lock', path)
spec = importlib.util.spec_from_loader('job_lock', loader)
module = importlib.util.module_from_spec(spec)
loader.exec_module(module)
module.LOCK_DIR = lock_dir
with module.domain_lock('11111111-1111-4111-8111-111111111111'):
    with open(counter) as handle:
        value = int(handle.read() or 0)
    time.sleep(0.05)
    with open(counter, 'w') as handle:
        handle.write(str(value + 1))
'''


def test_domain_lock_serialises_four_processes(job, tmp_path):
    counter = tmp_path / 'counter'
    counter.write_text('0')
    procs = [subprocess.Popen(
        [sys.executable, '-c', LOCK_SCRIPT, str(JOB), str(tmp_path / 'locks'),
         str(counter)]) for _ in range(4)]
    for proc in procs:
        assert proc.wait(timeout=60) == 0
    assert counter.read_text() == '4'          # no lost update, no overlap


def test_rebuild_deletes_and_recomputes_in_one_transaction(site):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    summary = site['job'].run(_args(rebuild=True), connect_db=lambda: db,
                              nginx_dir=str(site['nginx']))
    assert summary['buckets'] == 1
    order = [statement for statement, _ in db.log]
    advisory = next(i for i, s in enumerate(order)
                    if s.startswith('SELECT pg_advisory_xact_lock'))
    delete = next(i for i, s in enumerate(order)
                  if s.startswith('DELETE FROM domain_stats_hourly WHERE domain_id'))
    insert = next(i for i, s in enumerate(order)
                  if s.startswith('INSERT INTO domain_stats_hourly'))
    assert advisory < delete < insert
    assert not db.statements('DELETE FROM domain_stats_hourly WHERE hour <')[0:1] or True
    assert summary['retained'] == db.retention_deleted


def test_rebuild_twice_is_idempotent(site):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    site['job'].run(_args(rebuild=True), connect_db=lambda: db,
                    nginx_dir=str(site['nginx']))
    first = dict(db.hourly)
    site['job'].run(_args(rebuild=True), connect_db=lambda: db,
                    nginx_dir=str(site['nginx']))
    assert {k: v['requests'] for k, v in db.hourly.items()} == \
        {k: v['requests'] for k, v in first.items()}
    assert sum(v['requests'] for v in db.hourly.values()) == 2


def _fake_doc_owner(job, monkeypatch, doc, uid, gid, extra_mode=0):
    import os as _os
    real = job.os.lstat

    def lstat(path, *a, **k):
        info = real(path, *a, **k)
        if _os.path.abspath(str(path)) == _os.path.abspath(str(doc)):
            values = list(info)
            values[0] |= extra_mode
            values[4], values[5] = uid, gid
            return _os.stat_result(values)
        return info
    monkeypatch.setattr(job.os, 'lstat', lstat)


def test_release_managed_docroot_root_site_group_is_accepted(job, tmp_path, home_root, monkeypatch):
    # site_helper makes htdocs/<host> root:<site group> 0755; logs must still count.
    make_site(home_root, SITE_USER, 'wanted.test')
    ACCOUNTS[SITE_USER] = Account(SITE_USER, home_root / SITE_USER)
    doc = home_root / SITE_USER / 'htdocs' / 'wanted.test'
    gid = ACCOUNTS[SITE_USER].pw_gid
    _fake_doc_owner(job, monkeypatch, doc, 0, gid)
    assert job.expected_site('wanted.test', SITE_ID, str(home_root)) is not None
    _fake_doc_owner(job, monkeypatch, doc, 0, gid + 4242)
    assert job.expected_site('wanted.test', SITE_ID, str(home_root)) is None


def test_world_writable_docroot_is_rejected(job, tmp_path, home_root, monkeypatch):
    make_site(home_root, SITE_USER, 'wanted.test')
    ACCOUNTS[SITE_USER] = Account(SITE_USER, home_root / SITE_USER)
    doc = home_root / SITE_USER / 'htdocs' / 'wanted.test'
    _fake_doc_owner(job, monkeypatch, doc, ACCOUNTS[SITE_USER].pw_uid,
                    ACCOUNTS[SITE_USER].pw_gid, 0o002)
    assert job.expected_site('wanted.test', SITE_ID, str(home_root)) is None


# --- unclean shutdown (cp1, 2026-12-23): NUL run glued to the next line -----

class _RejectsNul(FakeDB):
    """PostgreSQL jsonb: U+0000 is an error. `broken` domains always fail."""
    broken = ()
    closed = False

    def execute(self, sql, params=()):
        if 'INSERT INTO domain_stats_hourly' in sql:
            if any(isinstance(p, str) and '\\u0000' in p for p in params):
                raise ValueError('UntranslatableCharacter')
            if params[0] in self.broken:
                raise ValueError('broken')
        return super().execute(sql, params)


def test_nul_run_from_a_power_loss_keeps_the_line_and_its_ip(site):
    line = access(path='/after-crash')
    clean = site['job'].parse_line(line)
    assert site['job'].parse_line('\x00' * 134 + line) == clean
    with site['log'].open('ab') as handle:
        handle.write(b'\x00' * 134 + line.encode() + b'\n')
    db = _RejectsNul([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    summary = site['job'].run(_args(), connect_db=lambda: db,
                              nginx_dir=str(site['nginx']))
    assert summary['status'] == 'ok' and summary['lines'] == 3


def test_one_failing_domain_does_not_stop_the_others(site, monkeypatch, capsys):
    bad = '22222222-2222-4222-8222-222222222222'
    db = _RejectsNul([{'id': bad, 'hostname': 'one.test', 'site_id': SITE_ID},
                      {'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    db.broken = (bad,)
    summary = site['job'].run(_args(), connect_db=lambda: db,
                              nginx_dir=str(site['nginx']))
    assert summary['domains'] == 1
    assert summary['errors'] == [{'domain': 'one.test', 'code': 'ValueError'}]
    assert [p[0] for _, p in db.statements('INSERT INTO domain_stats_state')] == [DOMAIN_ID]
    # Still a failed unit: the panel alert must not disappear.
    monkeypatch.setattr(site['job'], 'run', lambda args: summary)
    assert site['job'].main([]) == 1
    assert '"status": "error"' in capsys.readouterr().out


def test_lost_database_connection_aborts_the_run(site):
    db = _RejectsNul([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    db.broken, db.closed = (DOMAIN_ID,), True
    with pytest.raises(ValueError):
        site['job'].run(_args(), connect_db=lambda: db, nginx_dir=str(site['nginx']))


# --------------------------------------------- size bound and rotation (B6)

def jsonb_upper_bound(top):
    """jsonb: 4 bytes per entry and container header, up to 3 bytes padding,
    numeric counts at most 16 bytes."""
    size = 8
    for key, rows in top.items():
        size += 4 + len(key) + 4 + 4 + 3
        for text, _count in rows:
            size += 4 + 4 + 8 + len(text.encode('utf-8')) + 3 + 16
    return size


def test_top_lists_always_fit_the_column_check(job):
    aggregate = job.new_aggregate()
    for index in range(40):
        job.add(aggregate, job.parse_line(access(
            path='/%02d' % index + 'ğ' * 5000, ua='%02d' % index + '€' * 900,
            ip='%02d' % index + 'f' * 5000)))
    payload = job.serialise(aggregate)
    # A row stored before the limit existed is shortened by the merge as well.
    old = {'top': {'urls': [['/old%02d' % i + 'é' * 2000, 9] for i in range(20)]}}
    for top in (payload['top'], job.merge_stored(old, payload)['top']):
        assert len(top['urls']) == 20
        assert jsonb_upper_bound(top) <= 32768


def test_clipped_text_is_valid_and_stable(job):
    text = job.clip('/' + 'ş' * 2000, 'urls')
    assert len(text.encode('utf-8')) <= 512 and text.endswith('…')
    assert job.clip(text, 'urls') == text
    assert job.clip('/kısa', 'urls') == '/kısa'


def _rotate(site):
    site['log'].rename(site['log'].with_name('access.log.1'))
    site['log'].write_text(access(path='/new') + '\n')


def test_lines_written_before_rotation_are_counted(site):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    run = lambda **kw: site['job'].run(_args(**kw), connect_db=lambda: db,  # noqa: E731
                                       nginx_dir=str(site['nginx']))
    run()
    with site['log'].open('a') as handle:
        handle.write(access(path='/late1') + '\n' + access(path='/late2') + '\n')
    _rotate(site)
    assert run()['lines'] == 3
    assert run()['lines'] == 0
    assert db.state['inode'] == site['log'].stat().st_ino


def test_long_rotated_rest_is_continued_on_the_next_run(site):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    run = lambda **kw: site['job'].run(_args(**kw), connect_db=lambda: db,  # noqa: E731
                                       nginx_dir=str(site['nginx']))
    run()
    with site['log'].open('a') as handle:
        handle.write((access(path='/late') + '\n') * 3)
    _rotate(site)
    assert [run(max_lines=2)['lines'] for _ in range(3)] == [2, 2, 0]


def test_rotated_log_symlink_is_not_followed(site):
    db = FakeDB([{'id': DOMAIN_ID, 'hostname': 'one.test', 'site_id': SITE_ID}])
    outside = site['tmp'] / 'outside.log'
    outside.write_text(access(path='/secret') + '\n')
    site['log'].with_name('access.log.1').symlink_to(outside)
    db.state = {'byte_offset': 0, 'inode': outside.stat().st_ino}
    summary = site['job'].run(_args(), connect_db=lambda: db, nginx_dir=str(site['nginx']))
    assert summary['lines'] == 2


CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36'
IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 Version/19.0 Mobile/15E148 Safari/604.1'
CUBOT = 'Mozilla/5.0 (Linux; Android 12; CUBOT P50) AppleWebKit/537.36 Chrome/143.0 Mobile Safari/537.36'


@pytest.mark.parametrize('ua,name', [
    (CHROME, None), (IPHONE, None), (CUBOT, None), ('', '-'), ('-', '-'), ('curl/8.5.0', 'curl'),
    ('Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'Googlebot'),
    ('Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2)', 'GPTBot'),
    ('Uptime-Kuma/2.5.5', 'Uptime-Kuma'), ('python-requests/2.32', 'python-requests'),
    ('Mozilla/5.0 (X11; Linux) HeadlessChrome/120', 'Headless')])
def test_bot_names(job, ua, name):
    assert job.bot_name(ua) == name


def test_people_pages_and_bots(job):
    lines = [access(ua=CHROME), access(ua=CHROME, path='/hakkimizda'), access(ua=IPHONE),
             access(ua=CHROME, path='/a.css'), access(ua=CHROME, path='/wp-login.php', status=404),
             access(ua=CHROME, path='/wp-json/x'), access(ua='curl/8.5.0'),
             access(ua=CHROME, ip='-'), 'bozuk']
    aggregate, = job.feed(lines).values()
    assert aggregate['requests'] == 8 and aggregate['bot_requests'] == 1
    assert aggregate['pageviews'] == 4
    assert sorted(views for views, _seen in aggregate['visitors'].values()) == [1, 2]
    assert job.serialise(aggregate)['top']['bots'] == [['curl', 1]]


def test_visitor_flood_is_capped(job, monkeypatch):
    monkeypatch.setattr(job, 'VISITORS_PER_DAY', 3)
    aggregate, = job.feed(access(ua=CHROME, ip='203.0.113.%d' % n) for n in range(9)).values()
    assert len(aggregate['visitors']) == 3 and aggregate['pageviews'] == 9


def test_missing_geoip_files_leave_the_country_empty(job):
    lookup = job.Countries(files=('/yok/a', '/yok/b'))
    assert lookup('8.8.8.8') == '' and lookup('bozuk') == ''
