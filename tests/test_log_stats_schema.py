"""Schema and systemd contract for log statistics.

Textual assertions on the migration and units document the operational
contract (90-day retention, bounded memory, five-minute cadence) so a future
edit cannot silently drop them.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / 'services' / 'control-api' / 'migrations' / '023_log_stats.sql'
UNITS = ROOT / 'ops' / 'systemd'
READER = ROOT / 'ops' / 'cloudpanel-logreader'
JOB = ROOT / 'ops' / 'cloudpanel-logstats-job'


@pytest.fixture(scope='module')
def sql():
    return MIGRATION.read_text()


def test_migration_number_and_registration(sql):
    assert MIGRATION.name == '023_log_stats.sql'
    assert 'INSERT INTO schema_migrations(version) VALUES (23)' in sql


def test_migration_creates_both_tables(sql):
    assert 'CREATE TABLE IF NOT EXISTS domain_stats_hourly' in sql
    assert 'CREATE TABLE IF NOT EXISTS domain_stats_state' in sql


def test_hourly_table_shape(sql):
    assert 'domain_id  uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE' in sql
    assert 'hour       timestamptz NOT NULL' in sql
    assert 'PRIMARY KEY (domain_id, hour)' in sql
    assert 'requests   bigint NOT NULL DEFAULT 0 CHECK (requests >= 0)' in sql


def test_hourly_json_columns_are_bounded(sql):
    assert "CHECK (jsonb_typeof(statuses) = 'object'" in sql
    assert "CHECK (jsonb_typeof(top) = 'object'" in sql
    assert "CHECK (jsonb_typeof(latency) = 'object'" in sql
    assert 'pg_column_size(statuses) <= 8192' in sql
    assert 'pg_column_size(top) <= 32768' in sql
    assert 'pg_column_size(latency) <= 4096' in sql


def test_state_table_tracks_offset_and_inode(sql):
    assert 'byte_offset bigint NOT NULL DEFAULT 0 CHECK (byte_offset >= 0)' in sql
    assert 'inode      bigint NOT NULL DEFAULT 0 CHECK (inode >= 0)' in sql
    assert 'file_size  bigint NOT NULL DEFAULT 0 CHECK (file_size >= 0)' in sql
    assert "PRIMARY KEY (domain_id, source)" in sql
    assert "source     text NOT NULL DEFAULT 'access'" in sql


def test_retention_is_documented_as_ninety_days(sql):
    assert 'Retention: 90 days' in sql
    assert 'DELETE' in sql or 'DELETE below' in sql


def test_indexes_support_range_queries(sql):
    assert 'domain_stats_hourly_hour' in sql
    assert 'ON domain_stats_hourly(hour DESC)' in sql


def test_units_exist():
    assert (UNITS / 'cloudpanel-logstats.service').is_file()
    assert (UNITS / 'cloudpanel-logstats.timer').is_file()


def test_service_runs_the_bounded_job():
    service = (UNITS / 'cloudpanel-logstats.service').read_text()
    assert 'Type=oneshot' in service
    assert 'ExecStart=/usr/local/sbin/cloudpanel-logstats-job' in service
    assert '--max-lines 100000' in service
    assert '--max-seconds 20' in service
    assert 'ProtectHome=read-only' in service
    assert 'ProtectSystem=strict' in service
    assert 'PrivateTmp=true' in service


def test_service_memory_cap_fits_a_four_gigabyte_host():
    service = (UNITS / 'cloudpanel-logstats.service').read_text()
    match = re.search(r'^MemoryMax=(\d+)M$', service, re.MULTILINE)
    assert match, 'MemoryMax must be set'
    assert int(match.group(1)) <= 512
    assert 'Nice=15' in service


def test_timer_runs_every_five_minutes():
    timer = (UNITS / 'cloudpanel-logstats.timer').read_text()
    assert 'OnCalendar=*:0/5' in timer
    assert 'Unit=cloudpanel-logstats.service' in timer
    assert 'WantedBy=timers.target' in timer


def test_helpers_are_executable():
    assert READER.stat().st_mode & 0o111
    assert JOB.stat().st_mode & 0o111


def test_reader_is_isolated_python():
    first = READER.read_text().splitlines()[0]
    assert first.startswith('#!') and 'python3 -I' in first


def test_reader_and_job_never_accept_caller_paths():
    reader = READER.read_text()
    job = JOB.read_text()
    # Paths come only from nginx discovery inside /home, never from payload keys.
    assert "payload.get('path')" not in reader
    assert "payload['path']" not in reader
    assert "payload.get('path')" not in job
