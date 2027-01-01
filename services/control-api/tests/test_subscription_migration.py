"""Migration 021: schema, plan seed and 1:1 backfill with legacy fixtures.

The backfill runs after a fixture set that mirrors production: two non-UUID
demonstration sites, managed UUID sites, a reseller-owned customer, measured
storage, a database and a mailbox. The same migration body is executed twice to
prove the backfill is idempotent and never duplicates a subscription.
"""
import os
from pathlib import Path
from uuid import uuid4

import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.errors import UniqueViolation

from database import connect

ROOT = Path(__file__).parents[1]
MIGRATIONS = ROOT / 'migrations'
BODY = (MIGRATIONS / '021_subscriptions.sql').read_text()
BACKFILL_BODY = BODY.replace('INSERT INTO schema_migrations(version) VALUES (21);', '')
UUID_SITE = '11111111-1111-4111-8111-111111111111'
NODE_SITE = '22222222-2222-4222-8222-222222222222'


def base_dsn():
    dsn = os.getenv('CONTROL_TEST_DATABASE_URL')
    if not dsn:
        pytest.skip('Set CONTROL_TEST_DATABASE_URL to an isolated test database owner DSN')
    return dsn


@pytest.fixture
def legacy_schema():
    base = base_dsn()
    name = 'legacy_' + uuid4().hex
    with connect(base) as db:
        db.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(name)))
    dsn = make_conninfo(base, options='-c search_path=' + name + ',public')
    try:
        with connect(dsn) as db:
            for path in sorted(MIGRATIONS.glob('[0-9]*.sql')):
                if int(path.name.split('_')[0]) < 21:
                    db.execute(path.read_text())
            db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                       "('u-r','reseller','x','reseller')")
            db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                       "('u-s','admin','x','superadmin')")
            db.execute("INSERT INTO users(id,username,password_hash,role,reseller_id) VALUES"
                       "('u-c','customer','x','customer','u-r')")
            db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,"
                       "kind,profile,state) VALUES"
                       "(%s,'one.example.test','php-fpm','u-c',128,250,'php','micro','ready'),"
                       "(%s,'two.example.test','docker','u-c',128,250,'node','small','ready')",
                       (UUID_SITE, NODE_SITE))
            db.execute("INSERT INTO site_storage(site_id,path,bytes) VALUES"
                       "(%s,%s,2048)", (UUID_SITE, '/home/ks' + UUID_SITE.replace('-', '')[:18] + '/storage'))
            db.execute("INSERT INTO site_databases(site_id,name,username,status) VALUES"
                       "(%s,'onedb','oneuser','ready')", (UUID_SITE,))
            domain_id = db.execute(
                "INSERT INTO mail_domains(site_id,domain) VALUES(%s,'two.example.test')"
                " RETURNING id", (NODE_SITE,)).fetchone()['id']
            db.execute("INSERT INTO mailboxes(domain_id,local_part,password_crypt) VALUES"
                       "(%s,'info','{SHA512-CRYPT}$6$aaaaaaaaaaaaaaaa$' || repeat('b',86))",
                       (domain_id,))
        yield dsn
    finally:
        with connect(base) as db:
            db.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(name)))


def apply_backfill(dsn):
    with connect(dsn) as db:
        db.execute(BACKFILL_BODY)


def snapshot(dsn):
    with connect(dsn) as db:
        return {
            'subscriptions': db.execute('SELECT count(*)::int AS n FROM subscriptions').fetchone()['n'],
            'domains': db.execute('SELECT count(*)::int AS n FROM domains').fetchone()['n'],
            'site_links': db.execute(
                'SELECT count(*)::int AS n FROM sites WHERE subscription_id IS NULL').fetchone()['n'],
            'usage': db.execute(
                'SELECT usage FROM subscriptions sub JOIN sites s ON s.subscription_id=sub.id'
                " WHERE s.id=%s", (UUID_SITE,)).fetchone()['usage'],
        }


def test_migration_head_and_tables(pg_dsn):
    head = max(int(path.name.split('_')[0]) for path in MIGRATIONS.glob('[0-9]*.sql'))
    with connect(pg_dsn) as db:
        assert db.execute('SELECT max(version) AS v FROM schema_migrations').fetchone()['v'] == head
        tables = {row['table_name'] for row in db.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema()")}
        assert {'service_plans', 'subscriptions', 'domains', 'subscription_events'} <= tables
        column = db.execute(
            "SELECT data_type FROM information_schema.columns"
            " WHERE table_schema=current_schema() AND table_name='sites'"
            " AND column_name='subscription_id'").fetchone()
        assert column['data_type'] == 'uuid'


def test_domain_hostname_is_partial_unique(pg_dsn):
    with connect(pg_dsn) as db:
        assert db.execute(
            "SELECT 1 FROM pg_constraint WHERE conname='domains_hostname_key'"
            " AND connamespace=current_schema()::regnamespace"
        ).fetchone() is None
        index = db.execute(
            "SELECT indexdef FROM pg_indexes WHERE schemaname=current_schema()"
            " AND indexname='domains_hostname_live'").fetchone()
        assert index and 'UNIQUE' in index['indexdef']
        assert "status <> 'deleted'" in index['indexdef']
        sub = db.execute(
            "INSERT INTO subscriptions(plan_key,limits) VALUES('micro','{}'::jsonb)"
            " RETURNING id").fetchone()['id']
        db.execute("INSERT INTO domains(subscription_id,hostname,kind,status,"
                   " deleted_at) VALUES(%s,'reuse.example.test','primary',"
                   " 'deleted',now())", (sub,))
        db.execute("INSERT INTO domains(subscription_id,hostname,kind,status)"
                   " VALUES(%s,'reuse.example.test','addon','active')", (sub,))
        assert db.execute("SELECT count(*)::int AS n FROM domains"
                          " WHERE hostname='reuse.example.test'").fetchone()['n'] == 2
        with pytest.raises(UniqueViolation):
            db.execute("INSERT INTO domains(subscription_id,hostname,kind,status)"
                       " VALUES(%s,'reuse.example.test','addon','active')", (sub,))


def test_plan_seed_from_capacity(pg_dsn):
    with connect(pg_dsn) as db:
        plans = {row['key']: row for row in db.execute('SELECT * FROM service_plans')}
        assert set(plans) == {'micro', 'small', 'legacy'}
        assert plans['micro']['is_default'] is True
        assert plans['micro']['limits']['max_sites'] == 1
        assert plans['small']['limits']['max_sites'] == 4
        assert set(plans['micro']['limits']['hosting_kinds']) == {
            'standard', 'mail_only', 'dns_only'}


def test_backfill_one_site_one_subscription_one_primary(legacy_schema):
    apply_backfill(legacy_schema)
    with connect(legacy_schema) as db:
        sites = db.execute('SELECT id,domain,subscription_id,owner_id FROM sites ORDER BY id').fetchall()
        assert len(sites) == 4
        for site in sites:
            assert site['subscription_id'] is not None
            row = db.execute(
                'SELECT d.hostname,d.kind,d.site_id,sub.owner_user_id,sub.reseller_id,'
                ' sub.plan_key,sub.status FROM subscriptions sub JOIN domains d'
                ' ON d.id=sub.primary_domain_id WHERE sub.id=%s', (site['subscription_id'],)).fetchone()
            assert row['hostname'] == site['domain']
            assert (row['kind'], row['site_id']) == ('primary', site['id'])
            assert row['status'] == 'active'
        assert db.execute(
            "SELECT count(*)::int AS n FROM domains WHERE kind='primary'").fetchone()['n'] == 4


def test_backfill_preserves_owner_reseller_and_legacy_rows(legacy_schema):
    apply_backfill(legacy_schema)
    with connect(legacy_schema) as db:
        managed = db.execute(
            'SELECT sub.owner_user_id,sub.reseller_id,sub.plan_key FROM subscriptions sub'
            ' JOIN sites s ON s.subscription_id=sub.id WHERE s.id=%s', (UUID_SITE,)).fetchone()
        assert managed == {'owner_user_id': 'u-c', 'reseller_id': 'u-r', 'plan_key': 'micro'}
        node = db.execute(
            'SELECT sub.owner_user_id,sub.reseller_id,sub.plan_key FROM subscriptions sub'
            ' JOIN sites s ON s.subscription_id=sub.id WHERE s.id=%s', (NODE_SITE,)).fetchone()
        assert node == {'owner_user_id': 'u-c', 'reseller_id': 'u-r', 'plan_key': 'small'}
        for demo in ('php-demo', 'node-demo'):
            row = db.execute(
                'SELECT sub.owner_user_id,sub.reseller_id,sub.plan_key,d.hostname'
                ' FROM sites s JOIN subscriptions sub ON sub.id=s.subscription_id'
                ' JOIN domains d ON d.id=sub.primary_domain_id WHERE s.id=%s', (demo,)).fetchone()
            assert row['owner_user_id'] is None
            assert row['reseller_id'] is None
            assert row['plan_key'] == 'legacy'
            assert row['hostname'].startswith('php.demo' if demo == 'php-demo' else 'node.demo')


def test_backfill_usage_matches_live_counts(legacy_schema):
    apply_backfill(legacy_schema)
    usage = snapshot(legacy_schema)['usage']
    assert usage['sites'] == 1
    assert usage['domains'] == 1
    assert usage['databases'] == 1
    assert usage['mailboxes'] == 0  # mailbox belongs to the node subscription
    assert usage['disk_bytes'] == 2048
    assert usage['approximate'] is True
    with connect(legacy_schema) as db:
        node = db.execute(
            'SELECT sub.usage FROM subscriptions sub JOIN sites s ON s.subscription_id=sub.id'
            ' WHERE s.id=%s', (NODE_SITE,)).fetchone()['usage']
    assert node['mailboxes'] == 1


def test_backfill_is_idempotent(legacy_schema):
    apply_backfill(legacy_schema)
    first = snapshot(legacy_schema)
    apply_backfill(legacy_schema)
    second = snapshot(legacy_schema)
    assert first == second
    assert second['subscriptions'] == 4


def test_only_one_live_primary_per_subscription(legacy_schema):
    apply_backfill(legacy_schema)
    with connect(legacy_schema) as db:
        sub_id = db.execute('SELECT subscription_id AS id FROM sites WHERE id=%s',
                            (UUID_SITE,)).fetchone()['id']
        with pytest.raises(Exception):
            with db.transaction():
                db.execute(
                    "INSERT INTO domains(subscription_id,hostname,kind,site_id,status)"
                    " VALUES(%s,'second.example.test','primary',%s,'active')",
                    (sub_id, UUID_SITE))


def test_limits_snapshot_is_frozen_copy(legacy_schema):
    apply_backfill(legacy_schema)
    with connect(legacy_schema) as db:
        before = db.execute('SELECT limits FROM subscriptions sub JOIN sites s'
                            ' ON s.subscription_id=sub.id WHERE s.id=%s',
                            (UUID_SITE,)).fetchone()['limits']
        db.execute("UPDATE service_plans SET limits=jsonb_set(limits,'{max_sites}','9')"
                   " WHERE key='micro'")
        after = db.execute('SELECT limits FROM subscriptions sub JOIN sites s'
                           ' ON s.subscription_id=sub.id WHERE s.id=%s',
                           (UUID_SITE,)).fetchone()['limits']
    assert after == before
    assert after['max_sites'] == 1


def test_hostname_is_case_insensitive_and_lower_case(legacy_schema):
    apply_backfill(legacy_schema)
    with connect(legacy_schema) as db:
        with pytest.raises(Exception):
            with db.transaction():
                db.execute("INSERT INTO domains(subscription_id,hostname,kind,status)"
                           " VALUES((SELECT subscription_id FROM sites WHERE id=%s),"
                           " 'ONE.EXAMPLE.TEST','addon','active')", (UUID_SITE,))


MIGRATION_049 = (MIGRATIONS / '049_plan_profile_micro_single_site.sql').read_text()


def test_migration_049_backfills_profile_and_micro_single_site_idempotently(pg_dsn):
    with connect(pg_dsn) as db:
        # Simulate a deployment from before the migration: no profile, old Micro.
        db.execute('UPDATE service_plans SET profile=NULL')
        db.execute("UPDATE service_plans SET limits=limits||'{\"max_addon\":1,\"max_subdomains\":2}'::jsonb"
                   " WHERE key='micro'")
        db.execute("INSERT INTO service_plans(key,name,limits) SELECT 'custom','Custom',limits"
                   " FROM service_plans WHERE key='small'")
        db.execute("UPDATE service_plans SET profile=NULL WHERE key='custom'")
        for _ in range(2):  # the second run must change nothing
            db.execute(MIGRATION_049)
            plans = {row['key']: row for row in db.execute('SELECT * FROM service_plans')}
            assert plans['micro']['profile'] == 'micro' and plans['legacy']['profile'] == 'micro'
            assert plans['small']['profile'] == 'small'
            assert plans['custom']['profile'] == 'micro'  # unchanged behaviour: not the small key
            assert plans['micro']['limits']['max_addon'] == 0
            assert plans['micro']['limits']['max_subdomains'] == 0
            assert plans['micro']['limits']['max_aliases'] == 5
            assert plans['small']['limits']['max_addon'] == 4
