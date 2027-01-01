"""The log job's visitor rows on real PostgreSQL."""
import importlib.machinery
import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path

from database import connect
from test_files_api_db import D1, files_pg, pg_dsn  # noqa: F401

JOB = Path(__file__).parents[3] / 'ops' / 'cloudpanel-logstats-job'
CHROME = 'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/143.0 Safari/537.36'


def load():
    loader = importlib.machinery.SourceFileLoader('logstats_visitors', str(JOB))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def line(when, ip, ua=CHROME):
    return '%s - - [%s] "GET / HTTP/1.1" 200 10 "-" "%s" "-"' % (
        ip, when.strftime('%d/%b/%Y:%H:%M:%S +0000'), ua)


def test_visitors(files_pg, monkeypatch):
    _client, dsn = files_pg
    job = load()
    monkeypatch.setattr(job, 'countries', lambda: lambda ip: 'TR' if ip.endswith('.1') else '')
    now = datetime.now(timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0)
    before = now - timedelta(days=1)

    def feed(lines):
        buckets = job.feed(lines)
        with connect(dsn) as db:
            for hour, aggregate in buckets.items():
                job.store_bucket(db, D1, hour, aggregate)
            job.store_visitors(db, D1, buckets)
    feed([line(now, '203.0.113.1'), line(now, '203.0.113.2'), line(now, '203.0.113.9', 'curl/8')])
    # The same person later that day, in the next run, and the day before.
    feed([line(now + timedelta(hours=1), '203.0.113.1'), line(before, '203.0.113.1'),
          line(now - timedelta(days=60), '203.0.113.3')])
    with connect(dsn) as db:
        rows = db.execute('SELECT day,country,views,last_seen FROM domain_visitors ORDER BY day,country').fetchall()
        assert [(r['day'], r['country'], r['views']) for r in rows] == [
            (before.date(), 'TR', 1), (now.date(), '', 1), (now.date(), 'TR', 2)]
        assert rows[2]['last_seen'] == now + timedelta(hours=1)
        assert db.execute('SELECT count(DISTINCT visitor) AS n FROM domain_visitors').fetchone()['n'] == 2
        hour = db.execute('SELECT requests,pageviews,bot_requests FROM domain_stats_hourly WHERE hour=%s',
                          (now,)).fetchone()
        assert (hour['requests'], hour['pageviews'], hour['bot_requests']) == (3, 2, 1)

    # A full day takes no new people.
    monkeypatch.setattr(job, 'VISITORS_PER_DAY', 2)
    feed([line(now, '203.0.113.50')])
    with connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM domain_visitors').fetchone()['n'] == 3
