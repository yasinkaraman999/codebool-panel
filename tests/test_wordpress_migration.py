"""Migration 024: WordPress tables, types, invariants and idempotence."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / 'services' / 'control-api' / 'migrations'
SQL = MIGRATIONS / '024_wordpress.sql'


def text():
    return SQL.read_text()


def test_migration_is_in_the_runner_directory_and_sequential():
    # The runner applies every numbered file. A later migration (for example
    # the git-deploy 026 change) extends the directory; this test only guards
    # the WordPress file's naming and the absence of duplicate versions.
    versions = sorted(int(path.name.split('_')[0]) for path in MIGRATIONS.glob('[0-9]*.sql'))
    assert versions == sorted(set(versions))
    assert versions[0] == 1
    assert SQL.name == '024_wordpress.sql'


def test_migration_records_version_24():
    assert 'INSERT INTO schema_migrations(version) VALUES (24);' in text()


def test_creates_exactly_the_three_owned_tables():
    tables = re.findall(r'CREATE TABLE IF NOT EXISTS (\w+)', text())
    assert tables == ['site_wordpress', 'wp_scan_results', 'wp_operations']


def test_never_drops_or_deletes_existing_data():
    assert not re.search(r'\bDROP\s+TABLE\b', text(), re.I)
    assert not re.search(r'\bDELETE\s+FROM\b', text(), re.I)
    assert not re.search(r'\bTRUNCATE\b', text(), re.I)
    assert not re.search(r'\bALTER\s+TABLE\b', text(), re.I)


def test_site_wordpress_is_one_row_per_site_without_secrets():
    body = text().split('CREATE TABLE IF NOT EXISTS site_wordpress', 1)[1].split(';', 1)[0]
    assert 'site_id     text PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE' in body
    assert 'domain_id   uuid REFERENCES domains(id) ON DELETE SET NULL' in body
    for column in ('version', 'locale', 'last_scan', 'admin_url'):
        assert column in body
    assert 'password' not in body.lower()
    assert 'CHECK' in body and "version ~ '^[0-9]+" in body


def test_scan_results_are_append_only_and_bounded():
    body = text().split('CREATE TABLE IF NOT EXISTS wp_scan_results', 1)[1].split(';', 1)[0]
    assert 'bigserial PRIMARY KEY' in body
    assert 'findings   jsonb NOT NULL' in body
    assert 'pg_column_size(findings) <= 262144' in body
    assert 'summary    jsonb NOT NULL' in body
    assert 'created_by text REFERENCES users(id) ON DELETE SET NULL' in body
    assert 'created_at timestamptz NOT NULL DEFAULT now()' in body


def test_operations_audit_every_type_and_status():
    body = text().split('CREATE TABLE IF NOT EXISTS wp_operations', 1)[1].split(';', 1)[0]
    assert "('install','update','scan','backup','restore','clone-staging')" in body
    assert "('running','ok','failed','rolled_back','busy','refused')" in body
    assert re.search(r'dry_run\s+boolean NOT NULL DEFAULT false', body)
    assert 'log_tail    text' in body
    assert 'created_by  text REFERENCES users(id)' in body
    assert 'password' not in body.lower()


def test_users_id_is_text_so_the_fk_must_be_text():
    # 001_identity.sql declares users.id text; a uuid FK would fail to apply.
    identity = (MIGRATIONS / '001_identity.sql').read_text()
    assert 'id text PRIMARY KEY' in identity
    assert 'created_by  uuid' not in text()
    assert len(re.findall(r'created_by\s+text', text())) == 2


def test_indexes_support_the_tab_queries():
    sql = text()
    for index in ('site_wordpress_domain', 'site_wordpress_detected',
                  'wp_scan_results_site', 'wp_scan_results_domain',
                  'wp_operations_site', 'wp_operations_type'):
        assert 'CREATE INDEX' in sql and index in sql


def test_site_wordpress_domain_is_unique_while_present():
    assert ('CREATE UNIQUE INDEX IF NOT EXISTS site_wordpress_domain\n'
            '  ON site_wordpress(domain_id) WHERE domain_id IS NOT NULL;') in text()


def test_jsonb_columns_are_typed_and_bounded():
    sql = text()
    assert sql.count("jsonb_typeof") >= 4
    assert sql.count('pg_column_size') >= 4
