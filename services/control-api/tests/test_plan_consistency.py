"""Plan inconsistencies #1-#3 (docs/service-plans.md section 6): pure rules and
the migration text. The database-backed checks live next to the API tests
(test_subscription_api, test_db_api, test_subscription_migration)."""
from pathlib import Path

import pytest

from subscription_api import (database_limit, database_quota_error,
                              plan_profile, plan_runtime, resolve_profile)

MIGRATION = (Path(__file__).parents[1] / 'migrations'
             / '049_plan_profile_micro_single_site.sql').read_text()


class FakeDb:
    def __init__(self, row):
        self.row = row
        self.queries = []

    def execute(self, query, params=()):
        self.queries.append((query, params))
        return self

    def fetchone(self):
        return self.row


# ------------------------------------------------------------------- #3
def test_profile_comes_from_the_plan_field_not_the_key():
    assert resolve_profile('small', 'starter') == 'small'
    assert resolve_profile('micro', 'small') == 'micro'
    assert plan_profile(FakeDb({'profile': 'small'}), 'brand-new') == 'small'
    assert plan_profile(FakeDb({'profile': 'micro'}), 'small') == 'micro'


def test_profile_fallback_only_when_null_or_unknown():
    assert resolve_profile(None, 'small') == 'small'
    assert resolve_profile(None, 'anything') == 'micro'
    assert resolve_profile('huge', 'anything') == 'micro'
    assert plan_profile(FakeDb(None), 'gone') == 'micro'
    assert plan_profile(FakeDb({'profile': None}), 'small') == 'small'


def test_plan_runtime_follows_the_explicit_profile():
    small = plan_runtime('custom', 'small')
    micro = plan_runtime('custom', 'micro')
    assert small['profile'] == 'small' and micro['profile'] == 'micro'
    assert small['php']['max_children'] > micro['php']['max_children']
    assert small['reserve_ram_mb'] > micro['reserve_ram_mb']
    assert plan_runtime('small')['profile'] == 'small'


def test_migration_backfills_profile_and_is_idempotent():
    assert 'ADD COLUMN IF NOT EXISTS profile' in MIGRATION
    assert "CASE WHEN key = 'small' THEN 'small' ELSE 'micro' END" in MIGRATION
    assert 'WHERE profile IS NULL' in MIGRATION
    assert 'ON CONFLICT (version) DO NOTHING' in MIGRATION


# ------------------------------------------------------------------- #2
def test_database_quota_rule():
    assert database_limit({'max_databases': 3}) == 3
    assert database_limit({}) is None and database_limit(None) is None
    assert database_limit({'max_databases': True}) is None
    assert database_quota_error({'max_databases': 3}, 2) is None
    assert database_quota_error({}, 99) is None  # unknown: caller's own cap
    full = database_quota_error({'max_databases': 3}, 3)
    assert '3' in full and 'sınır' in full
    assert 'hakkı yok' in database_quota_error({'max_databases': 0}, 0)


# ------------------------------------------------------------------- #1
def test_migration_makes_micro_single_site_idempotently():
    assert '"max_addon":0,"max_subdomains":0' in MIGRATION
    assert "WHERE key = 'micro'" in MIGRATION
    assert "IS DISTINCT FROM '0'" in MIGRATION
    # Snapshots are only aligned when no addon/subdomain is in use.
    assert "d.kind IN ('addon','subdomain')" in MIGRATION
