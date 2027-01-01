"""Migration 015 (WAF soak) static contract.

The schema is the safety net behind the API: an exception that cannot expire, a
protected rule id or a duplicate hit bucket must be rejected by PostgreSQL even
when a caller bypasses the Python validators.
"""
from pathlib import Path

ROOT = Path(__file__).parents[1]
SQL = (ROOT / 'migrations' / '015_waf_soak.sql').read_text()


def test_version_is_fifteen():
    assert 'INSERT INTO schema_migrations(version) VALUES(15);' in SQL


def test_hit_counters_are_bucketed_and_unique():
    assert 'CREATE TABLE waf_rule_hits' in SQL
    assert 'UNIQUE (bucket_start, host, rule_id, path)' in SQL
    assert 'blocked <= hits' in SQL
    assert 'CREATE INDEX waf_rule_hits_recent' in SQL
    assert 'CREATE INDEX waf_rule_hits_rule' in SQL
    assert 'CREATE INDEX waf_rule_hits_host' in SQL


def test_exceptions_always_expire_and_never_target_protected_rules():
    assert 'CREATE TABLE waf_exceptions' in SQL
    assert 'expires_at     timestamptz NOT NULL' in SQL
    assert 'CHECK (expires_at > created_at)' in SQL
    assert "rule_id NOT IN ('949110','949100','901001','901002')" in SQL
    assert 'deactivated_at timestamptz' in SQL
    assert 'WHERE active' in SQL


def test_state_row_is_singleton_and_audit_is_append_only():
    assert 'CREATE TABLE waf_soak_state' in SQL
    assert 'CHECK (id = 1)' in SQL
    assert 'CREATE TABLE waf_soak_audit' in SQL
    assert "action IN ('create','delete','apply','alert')" in SQL
    assert 'pg_column_size(detail) <= 4096' in SQL
